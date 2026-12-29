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
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse, Response
from .. import db, listquery as lq
from ..db import q, ex, now
from ..main import app, user, render, audit
from ..main_p2 import go, setting, setset
from . import tenancy as ten

router = APIRouter()
API_VERSION = "1"                 # URL major version
API_DOC_VERSION = "1.5.0"         # document version: additive changes bump the minor
MAX_PAGE = 1000                   # every list: at most 1000 rows per page
DEFAULT_PAGE = 100                # every list: 100 rows per page unless limit is sent
DEFAULT_RATE = 600                # requests per minute per API client
FAIL_RATE = 30                    # failed sign-ins per minute per address
IDEM_TTL = 86400
PAT_PREFIX = "mmit_pat_"
KEY_RX = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")
ten.SCOPES.update({"tickets:write": "Create tickets", "assets:write": "Create assets"})
# Extra scopes (field-level): without them the fields below are left out of every answer. Secrets are never returned, whatever the scopes.
EXTRA_SCOPES = {"config_text:read": "Extra: include device configuration text (already redacted of passwords, keys and communities)",
                "pii:read": "Extra: include personal details (names, usernames, email, phone, free-text notes)"}
ten.SCOPES.update(EXTRA_SCOPES)

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_idem(client_id TEXT, key TEXT, method TEXT, path TEXT, body_hash TEXT, status INTEGER, response TEXT, created REAL, token_id TEXT, PRIMARY KEY(client_id, key));
CREATE TABLE IF NOT EXISTS api_requests(id INTEGER PRIMARY KEY, ts TEXT, client_id TEXT, token_id TEXT, method TEXT, path TEXT, status INTEGER, ip TEXT, ms INTEGER, rid TEXT);
CREATE INDEX IF NOT EXISTS api_requests_ts ON api_requests(ts);
CREATE TABLE IF NOT EXISTS api_pii_grants(kind TEXT, ref TEXT, granted_by TEXT, ts TEXT, PRIMARY KEY(kind, ref));
"""

def migrate():
    for col, decl in (("kind", "TEXT DEFAULT 'oauth'"), ("name", "TEXT"), ("created_by", "TEXT"), ("created", "TEXT"), ("last_used", "TEXT"), ("last_ip", "TEXT"),
                      ("use_count", "INTEGER DEFAULT 0"), ("allow_ips", "TEXT"), ("revoked", "INTEGER DEFAULT 0"),
                      ("org_ids", "TEXT"), ("rotated_to", "TEXT"), ("rotated_from", "TEXT")):
        ten._ensure_col("api_tokens", col, decl)
    for col, decl in (("prev_secret_hash", "TEXT"), ("prev_until", "REAL"), ("rotated_ts", "TEXT"), ("last_used", "TEXT")):
        ten._ensure_col("api_clients", col, decl)
    ten._ensure_col("api_idem", "token_id", "TEXT")
    _revert_pii_grant()
    _audit_cols()
    _cmdb_cols()

ASSET_CMDB_FIELDS = ("name", "type", "vendor", "model", "os_version", "serial", "ip", "site", "owner_group", "criticality", "lifecycle_state", "org_id")
RETIRED_STATES = ("Retired", "Wiped", "Disposed")

def _cmdb_cols():
    """CMDB sync (GET /api/v1/assets): last_changed moves only when a CMDB field changes (never on polling), and deleted devices are kept as
    'retired' tombstones. Idempotent: columns, triggers and the table are IF NOT EXISTS; the backfill only fills empty values."""
    ten._ensure_col("assets", "updated_ts", "TEXT")
    for col in ("criticality", "lifecycle_state", "lifecycle_updated", "owner_group", "serial"): ten._ensure_col("assets", col, "TEXT")   # owned elsewhere; the triggers need them
    ten._ensure_col("ip_addrs", "mac", "TEXT")   # owned by ipamx; the asset list reads it
    with db.conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS asset_tombstones(id INTEGER PRIMARY KEY, name TEXT, type TEXT, vendor TEXT, model TEXT, os_version TEXT, serial TEXT, ip TEXT, "
                  "site TEXT, owner_group TEXT, criticality TEXT, last_seen TEXT, org_id INTEGER, deleted_ts TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS asset_tombstones_ts ON asset_tombstones(deleted_ts)")
        c.execute("UPDATE assets SET updated_ts=COALESCE(lifecycle_updated, last_seen, datetime('now','localtime')) WHERE updated_ts IS NULL")
        c.execute("CREATE TRIGGER IF NOT EXISTS trg_assets_cmdb_ins AFTER INSERT ON assets BEGIN "
                  "UPDATE assets SET updated_ts=datetime('now','localtime') WHERE id=NEW.id; DELETE FROM asset_tombstones WHERE id=NEW.id; END")
        c.execute("CREATE TRIGGER IF NOT EXISTS trg_assets_cmdb_upd AFTER UPDATE OF name, type, vendor, model, os_version, serial, ip, site, owner_group, criticality, lifecycle_state, org_id ON assets BEGIN "
                  "UPDATE assets SET updated_ts=datetime('now','localtime') WHERE id=NEW.id; END")
        c.execute("CREATE TRIGGER IF NOT EXISTS trg_assets_cmdb_del AFTER DELETE ON assets WHEN COALESCE(OLD.demo,0)=0 BEGIN "
                  "INSERT OR REPLACE INTO asset_tombstones(id,name,type,vendor,model,os_version,serial,ip,site,owner_group,criticality,last_seen,org_id,deleted_ts) "
                  "VALUES(OLD.id,OLD.name,OLD.type,OLD.vendor,OLD.model,OLD.os_version,OLD.serial,OLD.ip,OLD.site,OLD.owner_group,OLD.criticality,OLD.last_seen,OLD.org_id,"
                  "datetime('now','localtime')); END")
    ten._tables.clear()


_ASSET_SQL_BASE = (
    "SELECT * FROM (SELECT a.id, a.name, COALESCE((SELECT g.hostname FROM agents g WHERE g.asset_id=a.id AND COALESCE(g.hostname,'')<>'' ORDER BY g.last_seen DESC LIMIT 1), "
    "(SELECT i.hostname FROM ip_addrs i WHERE i.asset_id=a.id AND COALESCE(i.hostname,'')<>'' ORDER BY i.id LIMIT 1), a.name) hostname, a.type, a.vendor, a.model, a.os_version, "
    "a.serial, a.ip, (SELECT i.mac FROM ip_addrs i WHERE (i.asset_id=a.id OR (a.ip IS NOT NULL AND i.ip=a.ip)) AND COALESCE(i.mac,'')<>'' ORDER BY i.id LIMIT 1) mac, "
    "a.site, a.owner_group, a.criticality, CASE WHEN a.lifecycle_state IN ('Retired','Wiped','Disposed') THEN 'retired' ELSE a.status END status, a.last_seen, "
    "a.updated_ts last_changed, a.org_id FROM assets a "
    "UNION ALL SELECT t.id, t.name, t.name, t.type, t.vendor, t.model, t.os_version, t.serial, t.ip, NULL, t.site, t.owner_group, t.criticality, 'retired', t.last_seen, "
    "t.deleted_ts, t.org_id FROM asset_tombstones t WHERE t.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)))"
)

def _asset_sql_args(allowed):
    """Live devices plus deleted ones (tombstones), with the CMDB fields. Tombstones are also filtered by the key's customers explicitly."""
    return _ASSET_SQL_BASE, [json.dumps(sorted(int(o) for o in allowed))]

def assets_listing(request: Request, tok):
    p = request.query_params; base, args = _asset_sql_args(tok["allowed"])
    cs = (p.get("changed_since") or "").strip()
    if cs:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?", cs): raise ApiError(400, "invalid_parameter", "changed_since is a date or date-time (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
        base = base + " WHERE last_changed >= ?"; args.append(cs.replace("T", " "))
    return listing(request, tok, "assets", base, args, COLS_ASSETS)

def _revert_pii_grant():
    """Ruling (0.42): keys never get pii:read at upgrade. An unreleased 0.42 dev build added pii:read to every key once (flag api_pii_grant_v1=done);
    take exactly that back, once (flag -> reverted). Keys given pii:read on purpose afterwards keep it (they were granted after the flag, recorded in
    api_pii_grants). Idempotent: runs only while the flag says done."""
    if setting("api_pii_grant_v1") != "done": return
    kept = {(r["kind"], r["ref"]) for r in ten.q_raw("SELECT kind, ref FROM api_pii_grants")} if _has_table("api_pii_grants") else set()
    with db.conn() as c:
        for sel_sql, upd_sql, kind in (
            ("SELECT client_id, scopes FROM api_clients", "UPDATE api_clients SET scopes=? WHERE client_id=?", "client"),
            ("SELECT token_hash, scopes FROM api_tokens", "UPDATE api_tokens SET scopes=? WHERE token_hash=?", "token"),
        ):
            for r in c.execute(sel_sql).fetchall():
                sc = (r[1] or "").split()
                if "pii:read" in sc and (kind, r[0] if kind == "client" else r[0][:12]) not in kept:
                    c.execute(upd_sql, (" ".join(x for x in sc if x != "pii:read"), r[0]))
    setset("api_pii_grant_v1", "reverted")

def _has_table(t): return bool(ten.q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)))

def _audit_cols():
    """Audit rows written for API calls carry the customer (org_id) and the key (token_id), so a key narrowed to some customers reads only their rows.
    Idempotent: add the columns once, backfill only rows that have none, then the two columns are write-once (trigger)."""
    if not _has_table("audit"): return
    ten._ensure_col("audit", "org_id", "INTEGER"); ten._ensure_col("audit", "token_id", "TEXT")
    with db.conn() as c:
        c.execute("CREATE INDEX IF NOT EXISTS audit_org ON audit(org_id)")
        orgs = {"api:" + r[0]: r[1] for r in c.execute("SELECT client_id, org_id FROM api_clients").fetchall()}
        for r in c.execute("SELECT id, who, action FROM audit WHERE org_id IS NULL AND token_id IS NULL AND who LIKE 'api:%'").fetchall():
            m = re.search(r"\(token ([0-9a-f]{12})\)", r[2] or ""); o = orgs.get(r[1])
            if o is not None or m: c.execute("UPDATE audit SET org_id=?, token_id=? WHERE id=?", (o, m.group(1) if m else None, r[0]))   # both at once: write-once after
        c.execute("CREATE TRIGGER IF NOT EXISTS trg_audit_api_cols_once BEFORE UPDATE OF org_id, token_id ON audit WHEN OLD.org_id IS NOT NULL OR OLD.token_id IS NOT NULL "
                  "BEGIN SELECT RAISE(ABORT, 'audit customer and key are write-once'); END")

# ---------------------------------------------------------------- errors
class ApiError(HTTPException):
    """HTTPException with a stable machine-readable code (the middleware moves it into the body)."""
    def __init__(self, status: int, code: str, message, headers: dict | None = None):
        super().__init__(status, message, headers={**(headers or {}), "X-MMIT-Error-Code": code})

_DEFAULT_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed", 409: "conflict", 412: "precondition_failed", 413: "payload_too_large", 428: "precondition_required",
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
OVERLAP_MAX_HOURS = 7 * 24        # rotation overlap: 0 to 7 days
def rotate_overlap_hours(): return _cfg_int("api_rotate_overlap_hours", "MMIT_API_ROTATE_OVERLAP_HOURS", 24, 0, OVERLAP_MAX_HOURS)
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

def narrowed(t) -> bool:
    """True when the key was limited to chosen customers (org_ids) instead of the client's whole customer subtree."""
    return any(x.isdigit() for x in re.split(r"[\s,]+", t.get("org_ids") or ""))

def allowed_orgs(t) -> set:
    """Customers a token may read: the client's customer and every customer below it, narrowed to the key's chosen customers (org_ids) when set."""
    allowed = set(ten.subtree([t["org_id"]]))
    pick = {int(x) for x in re.split(r"[\s,]+", t.get("org_ids") or "") if x.isdigit()}
    return allowed & set(ten.subtree(sorted(pick))) if pick else allowed

def authenticate(request: Request, scope: str | None):
    """Bearer token (OAuth client-credentials token or personal access token). scope=None accepts any valid token."""
    from .. import authguard
    fail_guard(request); ip = authguard.client_ip(request)
    a = request.headers.get("authorization", "")
    if not a.lower().startswith("bearer "):
        note_fail(request); raise ApiError(401, "missing_token", "Bearer token required", {"WWW-Authenticate": "Bearer"})
    raw_t = ten.q_raw("SELECT * FROM api_tokens WHERE token_hash=?", (_hash(a[7:].strip()),))
    if not raw_t:
        note_fail(request); raise ApiError(401, "invalid_token", "Invalid or expired token", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    t = dict(raw_t[0])
    st = request.scope.setdefault("state", {})
    st["api_tok"] = {"client_id": t["client_id"], "token_id": t["token_hash"][:12], "kind": t.get("kind") or "oauth", "scopes": t["scopes"] or ""}
    if t.get("revoked") or (t.get("exp") or 0) <= time.time():
        note_fail(request); raise ApiError(401, "invalid_token", "Invalid or expired token", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if t.get("client_id"):
        clients = ten.q_raw("SELECT disabled FROM api_clients WHERE client_id=?", (t["client_id"],))
        if clients and clients[0]["disabled"]:
            note_fail(request); raise ApiError(401, "invalid_token", "Invalid or expired token", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if not _ip_ok(ip, t.get("allow_ips")):
        raise ApiError(403, "ip_not_allowed", "This token may not be used from this address")
    if scope is not None and scope not in (t["scopes"] or "").split():
        raise ApiError(403, "insufficient_scope", f"Token lacks scope {scope}", {"WWW-Authenticate": f'Bearer error="insufficient_scope" scope="{scope}"'})
    oid = t["org_id"]
    if oid is None: raise ApiError(401, "no_org_scope", "Token has no org scope")
    t["allowed"] = allowed_orgs(t)
    if not t["allowed"]: raise ApiError(403, "org_not_allowed", "None of this key's customers exist any more")
    limit = rate_per_min(); ok, remaining, reset, n = _hit("tok:" + (t["client_id"] or ""), limit)
    st["api_rl"] = _rl_headers(limit, remaining, reset)
    if not ok:
        wait = max(1, int(reset - time.time()))
        raise ApiError(429, "rate_limited", f"Rate limit of {limit} requests per minute exceeded; retry in {wait}s", {"Retry-After": str(wait), **st["api_rl"]})
    # msp=False: an API key is a customer-side caller, so provider-internal rows (in_scope(-1): org NULL people, internal compliance records,
    # proposals) are never visible to it, whatever customer it belongs to.
    st["api_scope"] = {"allowed": t["allowed"], "roles": {}, "admin_orgs": set(), "deny": False, "msp": False}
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

def audit_org(tok, org_id=None):
    """Customer an API audit row belongs to: the record's customer for writes, else the key's own customer when the key covers it, else the
    lowest customer the key is narrowed to."""
    al = tok.get("allowed") or allowed_orgs(tok)
    if org_id is not None and org_id in al: return org_id
    return tok["org_id"] if tok["org_id"] in al else (min(al) if al else None)

def _api_audit(tok, action, org_id=None):
    try: ex("INSERT INTO audit(ts,who,action,org_id,token_id) VALUES(?,?,?,?,?)", (now(), f"api:{tok['client_id']}", action, audit_org(tok, org_id), tok["token_hash"][:12]))
    except Exception:
        try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{tok['client_id']}", action))   # before the migration has run
        except Exception: pass

def log_read(tok, what, n): _api_audit(tok, f"API read {what} ({n} items)")

def log_write(tok, what, org_id=None): _api_audit(tok, f"API {what} (token {tok['token_hash'][:12]})", org_id)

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
    h = {"X-Total-Count": str(total), "X-Page-Limit": str(lim)}
    if has_more:
        h["Link"] = '<' + (_next_link(request, after_id=next_after, page=None) if next_after is not None and not ignored_page_mode else _next_link(request, page=page + 1, after_id=None)) + '>; rel="next"'
    log_read(tok, what, len(rows))
    return JSONResponse(body, headers=h)

def page_limit(p) -> int:
    """Rows per page for every list: limit (1..MAX_PAGE, larger values are clamped), default DEFAULT_PAGE."""
    return _int(p, "limit", DEFAULT_PAGE, 1, MAX_PAGE)

def listing(request: Request, tok, what: str, base_sql: str, args: list, cols: list):
    """A list from SQL (base_sql must expose an 'id' column). Filters go through the B-13 grammar; paging is limit + after_id (default order) or limit + page."""
    cs = lq.cols_of(cols); p = dict(request.query_params); _check_grammar(p, cs)
    qy = lq.parse(p, cs, default_sort="id", default_dir="asc", me=f"api:{tok['client_id']}")
    if qy.ignored: raise ApiError(400, "invalid_filter", "Filter not understood: " + "; ".join(qy.ignored[:5]))
    lim = page_limit(p)
    page = _int(p, "page", 1, 1, 10 ** 6, clamp=False)
    after = _int(p, "after_id", None, 0, None)
    default_order = qy.sort == [("id", "asc")]
    if after is not None and (page > 1 or not default_order): raise ApiError(400, "invalid_parameter", "after_id cannot be combined with page or sort; use page for sorted lists")
    csql, ca = lq.to_sql(qy, base_sql, args, cs, count=True); total = q(csql, ca, one=True)["n"]
    if after:
        qy.filters.append(lq.Filter("id", "gt", (after,), "int", f">{after}"))
    sql, a = lq.to_sql(qy, base_sql, list(args), cs, paged=False)
    if lim: sql += " LIMIT ? OFFSET ?"; a += [lim + 1, 0 if after else (page - 1) * lim]
    rows = q(sql, a); has_more = bool(lim and len(rows) > lim); rows = rows[:lim] if lim else rows
    return _envelope(request, tok, what, rows, total, lim, page, rows[-1]["id"] if rows else None, has_more, not default_order)

def listing_py(request: Request, tok, what: str, rows: list, cols: list, keep: tuple):
    """Same envelope and grammar for lists built in Python (vulns, edge devices, compliance). Paging is limit + page (100 by default, 1000 at most)."""
    cs = lq.cols_of(cols); p = dict(request.query_params); _check_grammar(p, cs)
    qy = lq.parse(p, cs, default_sort="", me=f"api:{tok['client_id']}")
    if qy.ignored: raise ApiError(400, "invalid_filter", "Filter not understood: " + "; ".join(qy.ignored[:5]))
    lim = page_limit(p); page = _int(p, "page", 1, 1, 10 ** 6, clamp=False)
    if p.get("after_id"): raise ApiError(400, "invalid_parameter", "after_id is not supported on this list; use page")
    out = lq.apply_py(qy, [{k: r.get(k) for k in keep} for r in rows], cs); total = len(out)
    win = out[(page - 1) * lim:(page - 1) * lim + lim]; has_more = total > page * lim
    return _envelope(request, tok, what, win, total, lim, page, None, has_more, True)

# ---------------------------------------------------------------- idempotency
def idempotent(request: Request, tok, payload: dict, fn):
    """Run fn() once per (client, Idempotency-Key). fn returns (status, body dict, headers dict). Same key + same request replays the stored answer
    (Idempotent-Replayed: true) to the same API key only (another key gets 409 idempotency_key_conflict); same key + a different request is 422; a failed attempt (4xx/5xx) is not stored so the caller can fix it and retry."""
    key = (request.headers.get("idempotency-key") or "").strip()
    if not key: raise ApiError(400, "idempotency_key_required", "Send an Idempotency-Key header (8-128 characters: letters, digits and . _ : -) with every create request")
    if not KEY_RX.match(key): raise ApiError(400, "invalid_idempotency_key", "Idempotency-Key must be 8-128 characters: letters, digits and . _ : -")
    cid = tok["client_id"]; t = time.time()
    bh = hashlib.sha256((request.method + " " + request.url.path + "\n" + json.dumps(payload, sort_keys=True, default=str)).encode()).hexdigest()
    try:
        with db.conn() as c: c.execute("INSERT INTO api_idem(client_id,key,method,path,body_hash,status,response,created,token_id) VALUES(?,?,?,?,?,NULL,NULL,?,?)", (cid, key, request.method, request.url.path, bh, t, tok["token_hash"][:12]))
    except sqlite3.IntegrityError:
        row = ten.q_raw("SELECT * FROM api_idem WHERE client_id=? AND key=?", (cid, key))
        if not row: raise ApiError(409, "idempotency_in_progress", "Retry shortly", {"Retry-After": "1"})
        row = row[0]
        if row["token_id"] and row["token_id"] != tok["token_hash"][:12]:
            raise ApiError(409, "idempotency_key_conflict", "This Idempotency-Key was already used by another key of this API client; use a new Idempotency-Key")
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
    allowed = tok.get("allowed") or allowed_orgs(tok); oid = (tok["org_id"] if tok["org_id"] in allowed else min(allowed)) if org_id is None else org_id
    if oid not in allowed: raise ApiError(403, "org_not_allowed", "org_id is outside this token's customer")
    return oid

# ---------------------------------------------------------------- column definitions (shared by the endpoints and the OpenAPI document)
COLS_TICKETS = [("id", "ID", "int"), ("title", "Title"), ("requester", "Requester"), ("group_name", "Group"), ("assignee", "Assignee"), ("priority", "Priority"), ("status", "Status"),
                ("created", "Created", "datetime"), ("due", "Due", "datetime"), ("closed", "Closed", "datetime"), ("change_id", "Change", "int"), ("asset_id", "Asset", "int"), ("org_id", "Customer", "int")]
COLS_CHANGES = [("id", "ID", "int"), ("title", "Title"), ("change_type", "Type"), ("risk", "Risk"), ("requester", "Requester"), ("start", "Start", "datetime"), ("end", "End", "datetime"),
                ("status", "Status"), ("ticket_id", "Ticket", "int"), ("org_id", "Customer", "int")]
COLS_ASSETS = [("id", "ID", "int"), ("name", "Name"), ("hostname", "Hostname"), ("type", "Type"), ("vendor", "Vendor"), ("model", "Model"), ("os_version", "OS version"),
               ("serial", "Serial number"), ("ip", "IP address"), ("mac", "MAC address"), ("site", "Site"), ("owner_group", "Owner (team)"), ("criticality", "Criticality"),
               ("status", "Status (retired = retired, wiped, disposed or deleted)"), ("last_seen", "Last seen", "datetime"), ("last_changed", "Last changed (CMDB fields)", "datetime"),
               ("org_id", "Customer", "int")]
COLS_FINDINGS = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("title", "Title"), ("severity", "Severity"), ("status", "Status"),
                 ("first_seen", "First seen", "datetime"), ("disposition", "Disposition")]
COLS_SOFTWARE = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("software", "Software"), ("version", "Version"), ("source", "Source"), ("seen", "Seen", "datetime")]
COLS_SYSTEMS = [("id", "ID", "int"), ("name", "Name"), ("kind", "Kind"), ("baseline", "Baseline"), ("impact_c", "Confidentiality"), ("impact_i", "Integrity"), ("impact_a", "Availability"),
                ("emass_id", "eMASS ID"), ("org_id", "Customer", "int")]
COLS_VULNS = [("asset_id", "Asset", "int"), ("aname", "Asset name"), ("org_id", "Customer", "int"), ("cve_id", "CVE"), ("status", "Status"), ("public_exposed", "Public", "bool"), ("kev", "KEV", "bool"),
              ("kev_added", "KEV added", "date"), ("automatable", "Automatable"), ("tech_impact", "Technical impact"), ("first_seen", "First seen", "date"), ("bod_due", "BOD due", "date"),
              ("bod_rule", "BOD rule"), ("overdue", "Overdue", "bool")]
COLS_TOKEN_AUDIT = [
    ("token_id", "Key ID (12-char hash prefix)"),
    ("name", "Key name"),
    ("kind", "Kind (pat or oauth)"),
    ("client_id", "API client ID"),
    ("client_name", "API client name"),
    ("org_id", "Customer ID", "int"),
    ("customer", "Customer name"),
    ("state", "Key state (active, rotating out, expired, revoked)"),
    ("total_requests", "Total requests in window", "int"),
    ("ok_2xx", "Successful requests (2xx / 304)", "int"),
    ("denied_401", "Unauthorized attempts (401)", "int"),
    ("denied_403", "Forbidden attempts (403)", "int"),
    ("rate_429", "Rate-limited attempts (429)", "int"),
    ("err_4xx", "All 4xx client errors", "int"),
    ("err_5xx", "All 5xx server errors", "int"),
    ("last_used", "Last request time", "datetime"),
    ("last_ip", "Last direct client IP"),
    ("top_endpoints", "Most-called endpoints in window"),
    ("window_days", "Report window in days", "int"),
]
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
        if not a or (a["org_id"] is not None and a["org_id"] != oid and a["org_id"] not in (tok.get("allowed") or allowed_orgs(tok))): raise ApiError(422, "asset_not_found", "asset_id does not exist or is not visible to this token")
    if b.group_name and (b.group_name not in db.GROUPS or b.group_name in ("Admin", "Customer", "HR")): raise ApiError(422, "invalid_group", "group_name is not a resolver group")
    grp = b.group_name or ((a or {}).get("owner_group") or "Network"); who = f"api:{tok['client_id']}"
    tid = _new_ticket(b.title.strip(), b.description.strip(), b.priority, grp, who, a["id"] if a else None, None, org_id=oid)
    itsm.after_create(tid, ticket_type=b.ticket_type, impact=b.impact, urgency=b.urgency, source="api", who=who)
    row = q("SELECT id, ticket_key, title, priority, status, created, due, group_name, org_id FROM tickets WHERE id=?", (tid,), one=True)
    if row["priority"] == "P1": alerts.fire("P1", "critical", f"P1 ticket #{tid}: {row['title'][:120]}", org_id=oid)
    from . import apiwrite
    key = itsm.key(row); log_write(tok, f"create ticket {tid} {key}", oid)
    full = apiwrite._ticket_row(tid) or row
    ten.emit("ticket.created", {"id": tid, "key": key, "title": row["title"], "priority": row["priority"], "status": row["status"], "group_name": row["group_name"]}, org_id=oid)
    body = {"id": tid, "key": key, **{k: row[k] for k in ("title", "priority", "status", "created", "due", "group_name", "org_id")}}
    return 201, body, {"Location": f"/api/v1/tickets/{tid}", "ETag": apiwrite.ticket_etag(full)}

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
    log_write(tok, f"create asset {aid} {b.name.strip()[:60]}", oid)
    from . import apiwrite
    row = q("SELECT id, name, type, vendor, model, os_version, ip, site, status, last_seen, org_id FROM assets WHERE id=?", (aid,), one=True)
    raw_a = apiwrite._asset_raw_row(aid) or row
    return 201, row, {"Location": f"/api/v1/assets/{aid}", "ETag": apiwrite.asset_etag(raw_a)}

@router.post("/api/v1/tickets", status_code=201)
async def api_ticket_create(request: Request):
    from . import apiwrite
    tok = authenticate(request, "tickets:write")
    apiwrite._check_write_rate(request, tok)
    b = _validate(TicketIn, await _json_body(request))
    oid = _org_for(tok, b.org_id)
    apiwrite.require_write_enabled(oid, "tickets:write")
    return idempotent(request, tok, b.model_dump(), lambda: _create_ticket(tok, b))

@router.post("/api/v1/assets", status_code=201)
async def api_asset_create(request: Request):
    from . import apiwrite
    tok = authenticate(request, "assets:write")
    apiwrite._check_write_rate(request, tok)
    b = _validate(AssetIn, await _json_body(request))
    oid = _org_for(tok, b.org_id)
    apiwrite.require_write_enabled(oid, "assets:write")
    return idempotent(request, tok, b.model_dump(), lambda: _create_asset(tok, b))

@router.get("/api/v1/tickets/{tid}")
def api_ticket_get(tid: int, request: Request):
    from . import apiwrite
    tok = authenticate(request, "tickets:read")
    r = q("SELECT id, ticket_key, title, description, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id FROM tickets WHERE id=? AND COALESCE(demo,0)=0", (tid,), one=True)
    if not r: raise ApiError(404, "not_found", "No such ticket")
    log_read(tok, f"ticket {tid}", 1)
    return JSONResponse(r, 200, headers={"ETag": apiwrite.ticket_etag(r)})

@router.get("/api/v1/assets/{aid}")
def api_asset_get(aid: int, request: Request):
    from . import apiwrite
    tok = authenticate(request, "assets:read")
    asql, aargs = _asset_sql_args(tok["allowed"]); r = q(asql + " WHERE id=?", tuple(aargs) + (aid,), one=True)
    if not r: raise ApiError(404, "not_found", "No such asset")
    log_read(tok, f"asset {aid}", 1)
    raw_a = apiwrite._asset_raw_row(aid)
    hdrs = {"ETag": apiwrite.asset_etag(raw_a)} if raw_a else {}
    return JSONResponse(r, 200, headers=hdrs)

def _csv_cell(v) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on CSV export."""
    s_ = "" if v is None else str(v)
    return ("'" + s_) if s_[:1] in ("=", "+", "-", "@", "\t", "\r") else s_

def _clamp_days(v, default=30) -> int:
    try: n = int(v)
    except (TypeError, ValueError): return default
    return max(1, min(365, n))

def token_use_report(allowed_orgs_in, days: int = 30, org_id: int | None = None) -> list[dict]:
    """Per-key usage audit report over the last N days (1..365), strictly scoped to allowed_orgs_in (org_id IS NOT NULL).
    Uses api_requests.ip (direct connection IP, never X-Forwarded-For). Never returns raw secrets or full hashes."""
    import datetime as _dt
    allowed = {int(o) for o in (allowed_orgs_in or ()) if o is not None}
    if org_id is not None:
        allowed = allowed & {int(org_id)}
    if not allowed:
        return []
    days = _clamp_days(days)
    cutoff = (_dt.datetime.now() - _dt.timedelta(days=days)).isoformat(sep=" ")[:19]
    toks = ten.q_raw(
        "SELECT token_hash, client_id, org_id, name, kind, exp, created, last_used, revoked, rotated_to FROM api_tokens WHERE org_id IS NOT NULL AND org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY created DESC",
        (json.dumps(sorted(allowed)),),
    )
    if not toks:
        return []
    cnames = {c["client_id"]: c["name"] for c in ten.q_raw("SELECT client_id, name FROM api_clients")}
    onames = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    tids = sorted({x["token_hash"][:12] for x in toks})
    reqs = ten.q_raw(
        "SELECT token_id, ts, method, path, status, ip FROM api_requests WHERE token_id IN (SELECT value FROM json_each(?)) AND ts>=? ORDER BY id ASC",
        (json.dumps(tids), cutoff),
    )
    agg = {}
    for r in reqs:
        tid = r["token_id"]
        a = agg.setdefault(tid, {"total": 0, "ok": 0, "s401": 0, "s403": 0, "s429": 0, "s4xx": 0, "s5xx": 0, "last_ts": None, "last_ip": None, "eps": {}})
        st = int(r["status"] or 0)
        a["total"] += 1
        if 200 <= st < 300 or st == 304: a["ok"] += 1
        if st == 401: a["s401"] += 1
        if st == 403: a["s403"] += 1
        if st == 429: a["s429"] += 1
        if 400 <= st < 500: a["s4xx"] += 1
        if st >= 500: a["s5xx"] += 1
        a["last_ts"] = r["ts"]
        if r["ip"]: a["last_ip"] = r["ip"]
        ep = f"{r['method']} {r['path']}"
        a["eps"][ep] = a["eps"].get(ep, 0) + 1
    now_s = time.time()
    out = []
    for x in toks:
        tid = x["token_hash"][:12]
        a = agg.get(tid) or {"total": 0, "ok": 0, "s401": 0, "s403": 0, "s429": 0, "s4xx": 0, "s5xx": 0, "last_ts": None, "last_ip": None, "eps": {}}
        top = sorted(a["eps"].items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        state = "revoked" if x.get("revoked") else ("expired" if (x.get("exp") or 0) <= now_s else ("rotating out" if x.get("rotated_to") else "active"))
        out.append({
            "token_id": tid,
            "name": x.get("name") or (x.get("kind") or "oauth"),
            "kind": x.get("kind") or "oauth",
            "client_id": x["client_id"],
            "client_name": cnames.get(x["client_id"], x["client_id"]),
            "org_id": x["org_id"],
            "customer": onames.get(x["org_id"], f"#{x['org_id']}"),
            "state": state,
            "total_requests": a["total"],
            "ok_2xx": a["ok"],
            "denied_401": a["s401"],
            "denied_403": a["s403"],
            "rate_429": a["s429"],
            "err_4xx": a["s4xx"],
            "err_5xx": a["s5xx"],
            "last_used": a["last_ts"] or x.get("last_used") or "",
            "last_ip": a["last_ip"] or "",
            "top_endpoints": ", ".join(f"{ep} ({n})" for ep, n in top),
            "window_days": days,
        })
    out.sort(key=lambda r: (-r["total_requests"], -(r["err_4xx"] + r["err_5xx"]), r["client_id"], r["token_id"]))
    return out

def token_use_summary(rows: list[dict]) -> dict:
    return {
        "keys": len(rows),
        "active": sum(1 for r in rows if r["state"] in ("active", "rotating out")),
        "requests": sum(r["total_requests"] for r in rows),
        "ok_2xx": sum(r["ok_2xx"] for r in rows),
        "denied": sum(r["denied_401"] + r["denied_403"] for r in rows),
        "err_5xx": sum(r["err_5xx"] for r in rows),
    }

@router.get("/api/v1/audit/tokens")
def api_token_audit(request: Request):
    tok = authenticate(request, "audit:read")
    days = _int(request.query_params, "days", 30, 1, 365)
    rows = token_use_report(tok["allowed"], days=days)
    return listing_py(request, tok, "token audit", rows, COLS_TOKEN_AUDIT, tuple(c[0] for c in COLS_TOKEN_AUDIT))

@router.get("/api/v1/token")
def api_token_info(request: Request):
    t = authenticate(request, None)
    return {"kind": t.get("kind") or "oauth", "name": t.get("name"), "client_id": t["client_id"], "org_id": t["org_id"], "scopes": sorted((t["scopes"] or "").split()),
            "expires_in": max(0, int(t["exp"] - time.time())), "allow_ips": [x for x in re.split(r"[\s,]+", t.get("allow_ips") or "") if x],
            "rate_limit_per_minute": rate_per_min()}

@router.api_route("/api/v{ver:int}/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_unknown(ver: int, rest: str, request: Request):
    if ver != int(API_VERSION): raise ApiError(404, "unsupported_version", f"API version v{ver} does not exist; this server speaks v{API_VERSION}", {"X-API-Supported-Versions": API_VERSION})
    allowed = _allowed_methods(request.url.path)
    if allowed and request.method not in allowed:   # the path exists, but not for this method: 405, not a misleading 404
        raise ApiError(405, "method_not_allowed", f"Method {request.method} is not allowed on this endpoint; use {', '.join(sorted(allowed))}", {"Allow": ", ".join(sorted(allowed))})
    raise ApiError(404, "not_found", "No such endpoint")

_PATH_METHODS: list = [None]

def _allowed_methods(path: str) -> set:
    """Methods any real /api route accepts on this path (empty when no route matches the path at all)."""
    from . import apispec
    if _PATH_METHODS[0] is None:
        out = []
        for c in apispec._contexts():
            p = c.path or ""
            if not p.startswith("/api/") or "{ver:int}" in p: continue
            rx = getattr(c, "path_regex", None) or getattr(c.original_route, "path_regex", None)
            if rx is not None: out.append((rx, set(c.methods or set())))
        _PATH_METHODS[0] = out
    found: set = set()
    for rx, ms in _PATH_METHODS[0]:
        if rx.match(path): found |= ms
    if "GET" in found: found.add("HEAD")
    return found - {"OPTIONS"} if found else found

# ---------------------------------------------------------------- middleware: request id, version, rate-limit headers, error envelope, ETag, request log
_PLAIN_ERRORS = {400: "Bad request", 401: "Unauthorized", 403: "Forbidden", 404: "Not found", 405: "Method not allowed", 413: "Payload too large", 429: "Too many requests"}
DEPRECATED: dict = {}      # path prefix -> {"sunset": "Wed, 01 Jul 2027 00:00:00 GMT", "link": "/docs/api#..."}; documented in docs/api/README.md
_RID_RX = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")   # a client-sent X-Request-Id is echoed only if it is 1-64 safe characters (no spaces, CR/LF or markup)

def _is_api(path): return path.startswith("/api/v") or path == "/oauth/token"

# ---------------------------------------------------------------- field-level hiding (every authenticated /api answer, applied in the middleware)
# Secrets are dropped from every answer whatever the scopes. Personal details need pii:read; configuration text needs config_text:read.
SECRET_KEYS = frozenset({"access_token", "agent_token", "api_key", "apikey", "auth_key", "auth_pass", "client_secret", "community", "key_pem", "csr_pem", "passphrase",
                         "passwd", "password", "pin", "priv_key", "private_key", "psk", "refresh_token", "secret", "secret_hash", "snmp_community", "token", "token_hash", "totp_secret"})
SECRET_SUFFIXES = ("_enc", "_key_pem", "_passphrase", "_password", "_psk", "_secret", "_secret_hash")
PII_KEYS = frozenset({"acked_by", "approved_by", "approver", "assigned_to", "assignee", "comments", "created_by", "decided_by", "disp_by", "email", "email-addresses", "full_name",
                      "isso_by", "mobile", "note", "notes", "owner", "owner_user", "partner_contact_email", "partner_contact_name", "partner_contact_phone", "phone", "phone2",
                      "poc", "proposed_by", "requester", "reviewed_by", "signer", "telephone-numbers", "updated_by", "username", "who", "work_email", "work_phone"})
CONFIG_KEYS = frozenset({"cfg_body", "config", "config_text", "running_config", "startup_config"})
API_FIELD_EXEMPT = ("/oauth/token",)   # the token answer is the one place a secret (the new access token) is meant to be returned
BINARY_ZIP_ALLOW = frozenset({("POST", "/api/v1/compliance/audit-bundle")})

def is_secret_key(k: str) -> bool:
    k = k.lower(); return k in SECRET_KEYS or k.endswith(SECRET_SUFFIXES)

def redact(obj, scopes: str | set):
    """(cleaned copy, set of classes that were dropped: secret, pii, config_text)."""
    sc = set(scopes.split()) if isinstance(scopes, str) else set(scopes)
    hide_pii, hide_cfg = "pii:read" not in sc, "config_text:read" not in sc; why: set = set()
    def walk(o):
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                lk = str(k).lower()
                if is_secret_key(lk): why.add("secret"); continue
                if hide_pii and lk in PII_KEYS: why.add("pii"); continue
                if hide_cfg and lk in CONFIG_KEYS: why.add("config_text"); continue
                out[k] = walk(v)
            return out
        if isinstance(o, list): return [walk(x) for x in o]
        return o
    return walk(obj), why

def allow(obj, tree):
    """(copy with only the fields the allow tree lists, True when something was dropped). tree None or True keeps the value as it is."""
    cut = [False]
    def walk(o, t):
        if t is True or t is None: return o
        if isinstance(o, list): return [walk(x, t) for x in o]
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if k in t: out[k] = walk(v, t[k])
                else: cut[0] = True
            return out
        return o
    return walk(obj, tree), cut[0]

def _route_tree(scope, method):
    r = scope.get("route"); path = getattr(r, "path", None)
    if not path: return False, None
    from . import apispec
    return apispec.field_tree(method, path)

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
        try:
            await self.app(scope, receive, cap)
        except Exception:
            # An unhandled error is turned into the 500 page/JSON by ServerErrorMiddleware, which sits outside every user middleware,
            # so that answer would leave without the API headers or envelope. Answer it here instead: same generic body, plus the envelope.
            if start: raise
            import logging
            logging.getLogger("mmit").exception("unhandled API error request_id=%s %s %s", rid, scope.get("method"), path)
            body = json.dumps({"detail": "Internal Server Error", "error": {"code": "internal_error", "message": "Internal Server Error", "status": 500, "request_id": rid},
                               "request_id": rid}, separators=(",", ":")).encode()
            await send({"type": "http.response.start", "status": 500, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                                                                (b"x-api-version", API_VERSION.encode()), (b"x-request-id", rid.encode("latin-1"))]})
            await send({"type": "http.response.body", "body": body})
            self._log(scope, 500, t0, rid)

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
                links = []
                if d.get("successor"): links.append(f'<{d["successor"]}>; rel="successor-version"')
                if d.get("link"): links.append(f'<{d["link"]}>; rel="deprecation"')
                if links: put("Link", ", ".join(links))
        if status >= 400 and path.startswith("/api/v") and "json" not in ctype and "text/event-stream" not in ctype:
            # A refusal written as HTML/plain text by an outer guard (for example the CSRF check on a write without a bearer token) still gets the JSON envelope.
            det = _PLAIN_ERRORS.get(status, "Request failed")
            if status == 403 and b"CSRF" in body: det = "CSRF validation failed"
            body = json.dumps({"detail": det}, separators=(",", ":")).encode(); ctype = "application/json"
            h = [(k, v) for k, v in h if k.lower() != b"content-type"] + [(b"content-type", b"application/json")]
        if status >= 400 and path != "/oauth/token" and "json" in ctype:
            try: d = json.loads(body)
            except ValueError: d = None
            if isinstance(d, dict) and "detail" in d and not isinstance(d.get("error"), dict):
                det = d["detail"]; msg = det if isinstance(det, str) else "Request validation failed"
                err = {"code": code or _DEFAULT_CODES.get(status) or ("internal_error" if status >= 500 else "error"), "message": msg, "status": status, "request_id": rid}
                if isinstance(det, list): err["details"] = [{"loc": x.get("loc"), "msg": x.get("msg"), "type": x.get("type")} if isinstance(x, dict) else x for x in det]
                d["error"] = err; d["request_id"] = rid; body = json.dumps(d, separators=(",", ":")).encode()
        tk = st.get("api_tok")
        if tk and 200 <= status < 300 and path not in API_FIELD_EXEMPT and body:
            known, tree = _route_tree(scope, method)
            try: d = json.loads(body) if "json" in ctype else None
            except ValueError: d = None
            r_path = getattr(scope.get("route"), "path", "")
            is_allowed_zip = (method, r_path) in BINARY_ZIP_ALLOW and ctype.startswith("application/zip")
            if not known or (d is None and tree is not None and not is_allowed_zip):   # fail closed: an undocumented answer, or one that is not JSON, returns nothing to a key
                status, ctype = 500, "application/json"; h = [(k, v) for k, v in h if k.lower() != b"content-type"] + [(b"content-type", b"application/json")]
                body = json.dumps({"detail": "This answer has no field allow-list", "error": {"code": "field_policy_missing", "message": "This answer has no field allow-list",
                                   "status": 500, "request_id": rid}, "request_id": rid}).encode()
            elif d is not None:
                d, cut = allow(d, tree)
                d2, why = redact(d, tk.get("scopes") or "")
                if cut: why = why | {"unlisted"}
                if why:
                    body = json.dumps(d2, ensure_ascii=False, allow_nan=False, separators=(",", ":"), default=str).encode()
                    put("X-MMIT-Hidden-Fields", ",".join(sorted(why)))
        if method == "GET" and status == 200 and "json" in ctype and path != "/oauth/token":
            et = next((v.decode("latin-1") for k, v in h if k.lower() == b"etag"), None)
            if not et:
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
    return [c for c in ten.q_raw("SELECT id, org_id, name, client_id, scopes, disabled, created_by, ts, last_used, prev_until, rotated_ts FROM api_clients ORDER BY name") if c["org_id"] in ao]

def _parse_ips(s):
    out = []
    for p in re.split(r"[\s,]+", (s or "").strip()):
        if not p: continue
        try: out.append(str(ipaddress.ip_network(p, strict=False)))
        except ValueError: raise ValueError(f"{p[:40]} is not an IP address or network")
    if len(out) > 20: raise ValueError("At most 20 addresses or networks")
    return out

@router.get("/apitokens", response_class=HTMLResponse)
def tokens_page(request: Request, msg: str = "", days: str = "30", org_id: str = "", u=Depends(user)):
    """API keys: API clients (OAuth client credentials) and personal access tokens for the customers this user administers.
    Sections are hidden, not greyed out, when the user may not use them (no administered customer, not a global administrator)."""
    ao = ten.admin_orgs(u); cl = _my_clients(u); ids = [c["client_id"] for c in cl]; ids_j = json.dumps(ids)
    toks = ten.q_raw("SELECT token_hash, client_id, org_id, name, scopes, exp, created, created_by, last_used, last_ip, use_count, allow_ips, revoked, org_ids, rotated_to, rotated_from FROM api_tokens WHERE kind='pat' AND client_id IN (SELECT value FROM json_each(?)) ORDER BY created DESC", (ids_j,)) if ids else []
    act = ten.q_raw("SELECT ts, client_id, token_id, method, path, status, ip, ms FROM api_requests WHERE client_id IN (SELECT value FROM json_each(?)) ORDER BY id DESC LIMIT 100", (ids_j,)) if ids else []
    names = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    t = time.time(); fmt = lambda x: time.strftime("%Y-%m-%d %H:%M", time.localtime(x))
    for x in toks:
        x["tid"] = x["token_hash"][:12]; x["expires"] = fmt(x["exp"])
        x["state"] = "revoked" if x["revoked"] else ("expired" if x["exp"] <= t else ("rotating out" if x["rotated_to"] else "active"))
        pick = [int(i) for i in (x["org_ids"] or "").split(",") if i.isdigit()]
        x["customers"] = ", ".join(sorted(names.get(i, f"#{i}") for i in pick)) if pick else f"{names.get(x['org_id'], x['org_id'])} and below"
    for c in cl:
        c["customer"] = names.get(c["org_id"], c["org_id"]); c["overlap"] = bool(c.get("prev_until") and c["prev_until"] > t)
        c["prev_until_s"] = fmt(c["prev_until"]) if c["overlap"] else ""
    orgs = sorted(({"id": i, "name": names[i]} for i in ao if i in names), key=lambda o: o["name"].lower())
    nopii = [{"kind": "client", "ref": c["id"], "label": f"API client {c['name']}", "id": c["client_id"], "customer": c["customer"]}
             for c in cl if not c["disabled"] and "pii:read" not in (c["scopes"] or "").split()]
    nopii += [{"kind": "token", "ref": x["tid"], "label": f"Key {x['name']}", "id": x["tid"], "customer": x["customers"]}
              for x in toks if x["state"] in ("active", "rotating out") and "pii:read" not in (x["scopes"] or "").split()]
    audit_days = _clamp_days(days)
    audit_org = int(org_id) if str(org_id or "").isdigit() and int(org_id) in ao else None
    from . import apiwrite
    audit_rows = token_use_report(ao, days=audit_days, org_id=audit_org) if ao else []
    audit_sum = token_use_summary(audit_rows)
    write_toggles = apiwrite.toggles_for_orgs(ao) if ao else {}
    return render(request, "apitokens.html", u, nopii=sorted(nopii, key=lambda r: (r["label"].lower(), str(r["id"]))), clients=[c for c in cl if not c["disabled"]], all_clients=cl, toks=toks, reqs=act, msg=msg, max_days=pat_max_days(), rate=rate_per_min(),
                  log_days=log_days(), overlap_hours=rotate_overlap_hours(), orgs=orgs, can_admin=bool(ao), new_secret=request.session.pop("new_secret", None),
                  platform=bool(u.get("is_platform_admin")), SCOPES=dict(sorted(ten.SCOPES.items())),
                  audit_rows=audit_rows, audit_sum=audit_sum, audit_days=audit_days, audit_org=audit_org,
                  write_toggles=write_toggles, WRITE_TOGGLE_SCOPES=apiwrite.WRITE_TOGGLE_SCOPES)

@router.get("/apitokens/audit.csv")
def tokens_audit_csv(days: str = "30", org_id: str = "", u=Depends(user)):
    import csv, io
    ao = ten.admin_orgs(u)
    if not ao:
        raise HTTPException(403, "Customer administrators only")
    oid = None
    if str(org_id or "").strip():
        if not str(org_id).isdigit() or int(org_id) not in ao:
            raise HTTPException(403, "Not allowed for that customer")
        oid = int(org_id)
    d = _clamp_days(days)
    rows = token_use_report(ao, days=d, org_id=oid)
    cols = [c[0] for c in COLS_TOKEN_AUDIT]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([_csv_cell(r.get(k)) for k in cols])
    audit(u, f"exported API token-use audit CSV ({d}d, {len(rows)} keys)")
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="api-token-audit-{d}d.csv"'})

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
    try: pick = sorted({int(x) for x in f.getlist("orgs") if str(x).strip()})
    except ValueError: return go("/apitokens", "Customers must be picked from the list")
    if set(pick) - set(ten.subtree([c["org_id"]])) or set(pick) - ten.admin_orgs(u): return go("/apitokens", "A key can only cover the API client's customer and customers below it that you administer")
    tok = PAT_PREFIX + secrets.token_urlsafe(32)
    with db.conn() as k:
        k.execute("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,allow_ips,use_count,revoked,org_ids) VALUES(?,?,?,?,?,?,?,?,?,?,0,0,?)",
                  (_hash(tok), c["client_id"], c["org_id"], " ".join(sorted(want)), time.time() + days * 86400, "pat", name, u["username"], now(), ",".join(ips) or None, ",".join(map(str, pick)) or None))
    audit(u, f"API token {_hash(tok)[:12]} created for client {c['client_id']} (org {c['org_id']}, scopes {' '.join(sorted(want))}, {days} days{', ips ' + ','.join(ips) if ips else ''}{', customers ' + ','.join(map(str, pick)) if pick else ''})")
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
def token_limits(u=Depends(user), rate: str = Form(""), max_days: str = Form(""), log_days_: str = Form("", alias="log_days"), overlap_hours: str = Form("")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator can change API limits")
    try:
        r, d, l = int(rate), int(max_days), int(log_days_); o = int(overlap_hours) if overlap_hours.strip() else rotate_overlap_hours()
        if not (10 <= r <= 1000000 and 1 <= d <= 3650 and 7 <= l <= 3650 and 0 <= o <= OVERLAP_MAX_HOURS): raise ValueError
    except ValueError: return go("/apitokens", f"Rate 10-1000000 per minute, token life 1-3650 days, request log 7-3650 days, rotation overlap 0-{OVERLAP_MAX_HOURS} hours (0 to 7 days)")
    setset("api_rate_per_min", str(r)); setset("api_pat_max_days", str(d)); setset("api_log_days", str(l)); setset("api_rotate_overlap_hours", str(o)); bust_cfg()
    audit(u, f"API limits: {r}/min per client, tokens up to {d} days, request log {l} days, rotation overlap {o} hours"); return go("/apitokens", "Limits saved")

@router.post("/apitokens/{tid}/rotate")
def token_rotate(request: Request, tid: str, u=Depends(user)):
    """One-click rotation: a new token with the same name, client, scopes, customers, addresses and expiry. The old one keeps working for the
    rotation overlap (setting, default 24 hours, never past its own expiry), then stops."""
    if not re.fullmatch(r"[0-9a-f]{12}", tid): raise HTTPException(404)
    r = ten.q_raw("SELECT * FROM api_tokens WHERE token_hash LIKE ? AND kind='pat'", (tid + "%",))
    if not r or r[0]["org_id"] not in ten.admin_orgs(u): raise HTTPException(404)
    o = r[0]; t = time.time()
    if o["revoked"] or o["exp"] <= t: return go("/apitokens", "Only an active token can be rotated")
    if o.get("rotated_to"): return go("/apitokens", "This token was already rotated; rotate its replacement instead")
    c = ten.q_raw("SELECT disabled FROM api_clients WHERE client_id=?", (o["client_id"],))
    if not c or c[0]["disabled"]: return go("/apitokens", "The API client is disabled")
    tok = PAT_PREFIX + secrets.token_urlsafe(32); nh = _hash(tok); hrs = rotate_overlap_hours(); until = min(o["exp"], t + hrs * 3600)
    with db.conn() as k:
        k.execute("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,allow_ips,use_count,revoked,org_ids,rotated_from) VALUES(?,?,?,?,?,?,?,?,?,?,0,0,?,?)",
                  (nh, o["client_id"], o["org_id"], o["scopes"], o["exp"], "pat", o["name"], u["username"], now(), o["allow_ips"], o["org_ids"], tid))
        k.execute("UPDATE api_tokens SET exp=?, rotated_to=? WHERE token_hash=?", (until, nh[:12], o["token_hash"]))
    audit(u, f"API token {tid} rotated to {nh[:12]} (client {o['client_id']}); the old token works until {time.strftime('%Y-%m-%d %H:%M', time.localtime(until))} ({hrs} h overlap)")
    request.session["new_secret"] = {"what": f"API token '{o['name']}' (rotated)", "id": nh[:12], "secret": tok}
    return go("/apitokens", f"Token rotated: copy the new one now. The old one keeps working for {hrs} hour(s)")

def _client_for_admin(u, cid):
    c = ten.q_raw("SELECT * FROM api_clients WHERE id=?", (cid,))
    if not c or c[0]["org_id"] is None or not ten._can(u, c[0]["org_id"]): raise HTTPException(404)
    return c[0]

def _add_pii(table, keycol, ref, scopes):
    sc = (scopes or "").split()
    if "pii:read" in sc: return False
    new_sc = " ".join(sorted(sc + ["pii:read"]))
    with db.conn() as k:
        if table == "api_clients" and keycol == "client_id": k.execute("UPDATE api_clients SET scopes=? WHERE client_id=?", (new_sc, ref))
        elif table == "api_tokens" and keycol == "token_hash": k.execute("UPDATE api_tokens SET scopes=? WHERE token_hash=?", (new_sc, ref))
        else: raise ValueError(f"unsupported pii target: {table}.{keycol}")
    return True

def _note_grant(kind, ref, u):
    with db.conn() as k: k.execute("INSERT OR REPLACE INTO api_pii_grants(kind, ref, granted_by, ts) VALUES(?,?,?,?)", (kind, ref, u["username"], now()))

@router.post("/apitokens/clients/{cid}/grant-pii")
def client_grant_pii(cid: int, u=Depends(user)):
    """One click: add pii:read to an API client (personal details in answers). Customer administrators only; CSRF by the form token; audited."""
    c = _client_for_admin(u, cid)
    if c["disabled"]: return go("/apitokens", "The API client is disabled")
    if not _add_pii("api_clients", "id", cid, c["scopes"]): return go("/apitokens", "That API client already has pii:read")
    _note_grant("client", c["client_id"], u)
    audit(u, f"API client {c['client_id']} granted pii:read (org {c['org_id']})"); return go("/apitokens", "pii:read granted to the API client")

@router.post("/apitokens/{tid}/grant-pii")
def token_grant_pii(tid: str, u=Depends(user)):
    """One click: add pii:read to a key (and to its API client, which sets the most a key can have). Customer administrators only; audited."""
    if not re.fullmatch(r"[0-9a-f]{12}", tid): raise HTTPException(404)
    r = ten.q_raw("SELECT token_hash, client_id, org_id, scopes, revoked FROM api_tokens WHERE token_hash LIKE ? AND kind='pat'", (tid + "%",))
    if not r or r[0]["org_id"] not in ten.admin_orgs(u): raise HTTPException(404)
    t = r[0]
    if t["revoked"]: return go("/apitokens", "That key is revoked")
    c = ten.q_raw("SELECT id, client_id, scopes, disabled FROM api_clients WHERE client_id=?", (t["client_id"],))
    if not c or c[0]["disabled"]: return go("/apitokens", "The key's API client is disabled")
    if not _add_pii("api_tokens", "token_hash", t["token_hash"], t["scopes"]): return go("/apitokens", "That key already has pii:read")
    _note_grant("token", tid, u)
    if _add_pii("api_clients", "id", c[0]["id"], c[0]["scopes"]): _note_grant("client", c[0]["client_id"], u)
    audit(u, f"API token {tid} granted pii:read (client {t['client_id']}, org {t['org_id']})"); return go("/apitokens", "pii:read granted to the key")

@router.post("/apitokens/clients/new")
async def client_new(request: Request, u=Depends(user)):
    """Create an API client (OAuth client credentials) for a customer this user administers; the secret is shown once."""
    f = await request.form(); name = (f.get("name") or "").strip()[:80]
    try: oid = int(f.get("org_id") or 0)
    except ValueError: oid = 0
    if not oid or not ten._can(u, oid): raise HTTPException(403, "You do not administer that customer")
    if not name: return go("/apitokens", "Give the API client a name")
    sc = sorted({s for s in f.getlist("scopes") if s in ten.SCOPES})
    if not sc: return go("/apitokens", "Pick at least one scope")
    cid, sec = "mmit_" + secrets.token_hex(8), secrets.token_urlsafe(32)
    ex("INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)", (oid, name, cid, db.hashpw(sec), " ".join(sc), u["username"], now()))
    audit(u, f"API client {cid} created (org {oid}, scopes {' '.join(sc)})")
    request.session["new_secret"] = {"what": f"API client {cid}", "id": cid, "secret": sec}
    return go("/apitokens", "API client created: copy the secret now, it is shown once")

@router.post("/apitokens/clients/{cid}/rotate")
def client_rotate(request: Request, cid: int, u=Depends(user)):
    """New client secret; the old secret still gets tokens for the rotation overlap (setting, default 24 hours). Issued tokens keep their 1-hour life."""
    c = _client_for_admin(u, cid)
    if c["disabled"]: return go("/apitokens", "The API client is disabled")
    sec = secrets.token_urlsafe(32); hrs = rotate_overlap_hours(); until = time.time() + hrs * 3600 if hrs else 0
    with db.conn() as k: k.execute("UPDATE api_clients SET prev_secret_hash=?, prev_until=?, secret_hash=?, rotated_ts=? WHERE id=?",
                                   (c["secret_hash"] if hrs else None, until, db.hashpw(sec), now(), cid))
    audit(u, f"API client {c['client_id']} secret rotated ({hrs} h overlap for the old secret)")
    request.session["new_secret"] = {"what": f"API client {c['client_id']} (new secret)", "id": c["client_id"], "secret": sec}
    return go("/apitokens", f"Secret rotated: copy the new one now. The old one keeps working for {hrs} hour(s)")

@router.post("/apitokens/clients/{cid}/disable")
def client_disable(cid: int, u=Depends(user)):
    c = _client_for_admin(u, cid)
    with db.conn() as k:
        k.execute("UPDATE api_clients SET disabled=1, prev_secret_hash=NULL, prev_until=0 WHERE id=?", (cid,))
        k.execute("UPDATE api_tokens SET revoked=1 WHERE client_id=?", (c["client_id"],))
    audit(u, f"API client {c['client_id']} disabled; its tokens are revoked"); return go("/apitokens", "API client disabled; its tokens are revoked")
