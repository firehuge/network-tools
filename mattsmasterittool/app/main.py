import ipaddress
import os, io, csv, json, secrets, datetime as dt, calendar as cal, shutil, sqlite3, re
from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException, Depends, Header
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, JSONResponse, FileResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from .db import init, q, ex, now, hashpw, checkpw, GROUPS, DATA_DIR, DB_PATH
from . import monitor, cve, alerts, exports
from . import security as sec
from . import csvsafe; csvsafe.install(); csvsafe.install_xlsx()   # every CSV and XLSX export neutralises spreadsheet formulas

from contextlib import asynccontextmanager

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    _start()
    yield

app = FastAPI(title="Matt's Master IT Tool (MVP)", lifespan=_lifespan)
secret_file = os.path.join(DATA_DIR, "session_secret")
os.makedirs(DATA_DIR, exist_ok=True)
if not os.path.exists(secret_file):
    open(secret_file, "w").write(secrets.token_hex(32)); os.chmod(secret_file, 0o600)
else:
    try: os.chmod(secret_file, 0o600)
    except OSError: pass
_https_only = os.environ.get("MMIT_COOKIE_HTTPS", "").lower() in ("1", "true", "yes") or os.environ.get("MMIT_TLS", "").lower() in ("1", "true", "yes")
# Last added = outermost. Session must wrap Idle/CSRF and the display time zone.
from .tzlocal import DisplayTZMiddleware
app.add_middleware(DisplayTZMiddleware)
app.add_middleware(sec.SecurityHeadersMiddleware)
app.add_middleware(sec.CSRFMiddleware)
try:
    from . import demo_mode as _demo   # opt-in public demo gate (MMIT_DEMO_MODE=1); inert otherwise
except ImportError:   # public builds ship without the hosted-demo module
    _demo = None
if _demo is not None:
    app.add_middleware(_demo.DemoGuardMiddleware)   # outside CSRF: demo guardrails refuse before any body is buffered
app.add_middleware(sec.SessionIdleMiddleware)
from .sessionsign import Sha256SessionMiddleware   # HMAC-SHA-256 cookie signer; old SHA-1 cookies accepted for one session lifetime (B-20)
app.add_middleware(Sha256SessionMiddleware, secret_key=open(secret_file).read().strip(), data_dir=DATA_DIR, max_age=72 * 3600,
                   same_site="lax", https_only=_https_only)
app.add_middleware(sec.SecureCookieMiddleware)   # outermost: Secure flag on every cookie served over HTTPS
app.add_middleware(sec.RequestSizeMiddleware)
app.add_middleware(sec.RedirectGuardMiddleware)   # outermost: no redirect may leave this host (forged 'back' fields)
from .db import RequestConnMiddleware
app.add_middleware(RequestConnMiddleware)   # B-68: one SQLite connection per request (outermost, wraps every other middleware)
T = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
def _redacted_html(v):
    """Escape masked evidence text for HTML but keep the <redacted> / <redacted:hash> markers readable as on the evidence page."""
    from markupsafe import Markup, escape
    s = str(v or "")
    parts = []; pos = 0
    for m in re.finditer(r"<redacted(:[0-9a-f]+)?>", s):
        parts.append(escape(s[pos:m.start()]))
        parts.append(Markup("<redacted") + escape(m.group(1) or "") + Markup(">"))
        pos = m.end()
    parts.append(escape(s[pos:]))
    return Markup("").join(parts)
T.env.filters["redacted_html"] = _redacted_html
from fastapi.staticfiles import StaticFiles
class _CachedStatic(StaticFiles):
    """/static: the stylesheet and palette script (versioned URLs, so a long cache is safe)."""
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        if r.status_code == 200: r.headers["Cache-Control"] = "public, max-age=604800"
        return r
app.mount("/static", _CachedStatic(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
SLA_HOURS = {"P1": 4, "P2": 8, "P3": 24, "P4": 72}

def _start():
    init()
    import threading as _t, logging as _lg
    from . import fips, keyvault   # B-07 / CR-02: FIPS-strict outbound TLS/SSH policy; finish a key rotation a restart interrupted
    try: fips.apply_policy()
    except Exception: _lg.getLogger("mmit").exception("FIPS policy")
    _t.Thread(target=keyvault.resume_pending, daemon=True, name="mmit-key-rotation-resume").start()
    if os.environ.get("ITOPS_POLLER", "1") == "1": monitor.start_background(int(os.environ.get("ITOPS_POLL_SECONDS", "60")))
    if os.environ.get("ITOPS_SCANNER", "1") == "1":
        from . import scanner; scanner.start_background(int(os.environ.get("ITOPS_SCANNER_SECONDS", "10")))
    if os.environ.get("ITOPS_RUNNER", "1") == "1":
        from . import runner; runner.start_background(int(os.environ.get("ITOPS_RUNNER_SECONDS", "30")))
    if os.environ.get("ITOPS_P4", "1") == "1":
        from . import p4; p4.start_background(int(os.environ.get("ITOPS_P4_SECONDS", "30")))

# ---------- helpers ----------
class NeedLogin(Exception): pass
class NeedMfaEnroll(Exception): pass
class NeedPwChange(Exception): pass
@app.exception_handler(NeedPwChange)
def _npc(req, exc): return RedirectResponse("/me/password?msg=Set%20a%20new%20password%20to%20continue.", 303)
def bind_session(request, uid):
    """Sign-in: remember the account's session epoch (revocation) and the last sign-in time."""
    r = q("SELECT COALESCE(sess_epoch,0) e FROM users WHERE id=?", (uid,), one=True) or {}
    request.session["ep"] = int(r.get("e") or 0)
    try: from .p4 import sessions as _ss; _ss.on_sign_in(request, uid)   # B-27: last sign-in shown on the next page, session registry and limit
    except Exception: __import__("logging").getLogger("mmit").exception("session registry failed")
    try: ex("UPDATE users SET last_login=? WHERE id=?", (now(), uid))
    except Exception: pass
@app.exception_handler(NeedLogin)
def _nl(req, exc): return RedirectResponse("/login", 303)
class NeedBanner(Exception):
    def __init__(self, nxt="/"): self.nxt = nxt
@app.exception_handler(NeedBanner)
def _nb(req, exc):
    from urllib.parse import quote
    if req.method != "GET" or req.url.path.startswith("/api/"):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "Acknowledge the sign-in notice to continue"}, status_code=403)
    return RedirectResponse("/banner/after?next=" + quote(exc.nxt or "/", safe="/?=&"), 303)
@app.exception_handler(__import__("app.bizassets", fromlist=["BizView"]).BizView)
def _bizview(req, exc):
    return exc.resp

@app.exception_handler(NeedMfaEnroll)
def _nm(req, exc):
    return RedirectResponse("/settings/mfa?msg=Your%20organization%20requires%20multi-factor%20authentication.%20Set%20it%20up%20to%20continue.", 303)

def user(request: Request):
    uid = request.session.get("uid")
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None
    if not u or u.get("active", 1) == 0: raise NeedLogin()
    try:
        from .p4 import banner as _bn
        if _bn.needs_post_ack(request, request.url.path or "/"): raise NeedBanner(request.url.path + ("?" + request.url.query if request.url.query else ""))
    except NeedBanner:
        raise
    except Exception:
        pass
    if int(u.get("sess_epoch") or 0) != int(request.session.get("ep") or 0):   # Admin -> Users & access: sessions revoked
        request.session.clear(); raise NeedLogin()
    if u.get("must_change_pw") and (request.url.path or "/") not in ("/me/password", "/logout", "/theme"):
        raise NeedPwChange()
    from .db import canon_groups
    u["group_list"] = canon_groups(u["groups"])
    # Tenancy v2: global privilege is users.platform_admin only (set by migrate/bootstrap).
    try:
        from .p4 import tenancy as _ten
        _ten.enrich_user(u)
    except HTTPException:
        raise
    except Exception:
        # Fail closed on enrich errors: Admin *group* never implies global admin.
        u["is_platform_admin"] = bool(u.get("platform_admin"))
        u["is_admin"] = u["is_platform_admin"]
    from .p4 import tenancy as _ten
    _ten.enforce_module_locks(request, u)
    try:
        from .p4 import auditlog as _al
        if _al.expired(u):
            ex("UPDATE users SET active=0 WHERE id=?", (u["id"],)); request.session.clear(); raise NeedLogin()
        _al.enforce_readonly(request, u)
        from .p4 import auditview as _av   # auditor accounts assigned to an assessment window stay inside it
        _av.enforce_auditor_scope(request, u)
    except (HTTPException, NeedLogin):
        raise
    except Exception:
        pass
    try:
        from .p4 import mfa as _mfa
        if _mfa.user_needs_mfa_enroll(u) and not _mfa.mfa_enroll_path(request.url.path or "/"):
            raise NeedMfaEnroll()
    except NeedMfaEnroll:
        raise
    except Exception:
        pass
    try:   # global admin "View as role": read-only, privilege-lowering preview (app/p4/qol.py)
        if request.session.get("preview_role"):
            from .p4 import qol as _qol
            u = _qol.apply_preview(request, u)
    except HTTPException:
        raise
    except Exception:
        pass
    from . import bizassets as _bz   # E-00: business-only users get the read-only business-field CMDB view
    _bz.guard(request, u)
    _v = _bz.view(request, u)
    if _v is not None: request.state.biz_user = u; raise _bz.BizView(_v)
    return u

def require(u, *groups):
    """Group checks. The token Admin means global administrator (platform_admin flag),
    not users.groups membership — after tenancy v2 the group no longer confers global access."""
    if u.get("is_platform_admin") or u.get("is_admin"):
        return
    wanted = set(groups)
    if "Admin" in wanted:
        wanted.discard("Admin")
        if not wanted:
            raise HTTPException(403, "Global administrator (platform_admin) only")
    if wanted & set(u.get("group_list") or []):
        return
    raise HTTPException(403, f"Needs one of groups: {', '.join(groups)}")

def audit(u, action, **ctx):
    """Write an audit row (audit records v2). ctx may set event_type, outcome, target, src_ip; source and session come from the request."""
    from . import auditrec
    return auditrec.record(u["username"] if u else "system", action, **ctx)

def render(req, tpl, u, **kw):
    th = (q("SELECT v FROM settings WHERE k=?", (f"theme:{u['username']}",), one=True) or {}).get("v") if u else None
    th = th or req.cookies.get("theme") or "system"
    try: csrf = sec.ensure_csrf(req.session)
    except Exception: csrf = ""
    return T.TemplateResponse(req, tpl, dict(u=u, groups=GROUPS, theme=th if th in ("light", "dark", "system") else "system", now_date=dt.date.today().isoformat(), csrf_token=csrf, last_signin=req.session.pop("_prev", None), **kw))

def eol_color(d):
    if not d: return "grey"
    days = (dt.date.fromisoformat(d) - dt.date.today()).days
    return "red" if days < 0 else "yellow" if days <= 180 else "green"

def sla_info(t):
    if t["status"] in ("Resolved", "Closed"): return ("green", "Done")
    if not t.get("due"): return ("green", "No SLA")
    left = (dt.datetime.fromisoformat(t["due"]) - dt.datetime.now()).total_seconds() / 3600
    total = SLA_HOURS.get(t["priority"], 24)
    if left < 0: return ("red", f"BREACHED {abs(left):.1f}h ago")
    return ("yellow" if left < total * 0.25 else "green", f"{left:.1f}h left")

T.env.globals.update(eol_color=eol_color, sla_info=sla_info)
def _csrf_for(request):
    try: return sec.ensure_csrf(request.session)
    except Exception: return ""
T.env.globals["csrf_for"] = _csrf_for
STATUS_COLOR = {"up": "green", "warn": "yellow", "down": "red", "unknown": "grey"}
T.env.globals["STATUS_COLOR"] = STATUS_COLOR
from . import nav as _nav
T.env.globals["menu_for"] = _nav.menu_for
T.env.globals["nav_crumbs"] = _nav.crumbs
T.env.globals["nav_detail"] = lambda p: _nav.R.detail_for(p)
T.env.globals["palette_items"] = _nav.palette_items
T.env.globals["workspaces"] = _nav.WORKSPACES
T.env.globals["ws_hidden"] = _nav.ws_hidden
from .meta import APP_VERSION as _APPV
T.env.globals["asset_v"] = _APPV
T.env.globals["csp_nonce"] = sec.csp_nonce
def _scan_schedules():
    from . import scanner; return scanner.schedule_summary()
T.env.globals["scan_schedules"] = _scan_schedules
T.env.globals["can_open"] = _nav.can_open
def _page_help(path):
    """B-73: the one-line plain purpose of a menu page (registry Page.help, from app/data/page_help_lines.json); "" when there is none."""
    try:
        from . import nav_registry as _R
        pg = _R.PAGE_BY_HREF.get(path)
        return (getattr(pg, "help", "") or "") if pg else ""
    except Exception: return ""
T.env.globals["page_help"] = _page_help
def _export_qs(request, keep=()):
    """Active list filters (q, f_<col>, sort, dir, cols) as a query string, so a page's export links export exactly what the page shows."""
    from urllib.parse import urlencode
    try: p = request.query_params
    except Exception: return ""
    return urlencode([(k, v) for k, v in p.multi_items() if v != "" and (k in ("q", "sort", "dir", "cols") or k.startswith("f_") or k in keep)])
T.env.globals["export_qs"] = _export_qs
T.env.globals["is_portal_user"] = _nav.is_customer_only
T.env.globals["is_business_only"] = _nav.is_business_only
def _role_home(u):
    from . import rolehome as _rh
    return _rh.home(u)
T.env.globals["role_home"] = _role_home
def _crumbtail(rest):
    """'/0' -> 'New', '/12' -> '#12', '/12/edit' -> '#12 / edit' for the breadcrumb after the menu item."""
    parts = [p for p in (rest or "").strip("/").split("/") if p]
    return " / ".join("New" if p == "0" else f"#{p}" if p.isdigit() else p.replace("-", " ") for p in parts)
T.env.globals["crumbtail"] = _crumbtail
T.env.globals["has_no_role"] = _nav.has_no_role
def local_tz_label():
    """e.g. 'America/Chicago (CST)': the zone times are shown in for this request (user, else site default)."""
    from . import tzlocal
    return tzlocal.label()
T.env.globals["local_tz_label"] = local_tz_label

# ---------- auth ----------
def _sso_opts():
    try:
        from .p4 import sso; return sso.enabled()
    except Exception: return {}
def _ent_oidc_opts():
    try:
        from .p4 import oidc; return oidc.login_buttons()
    except Exception: return {}
def _webauthn_enabled():
    try:
        from .p4 import webauthn as _wa; return _wa.login_button_enabled()
    except Exception: return False
def _login_ctx(request, error=None):
    try: csrf = sec.ensure_csrf(request.session)
    except Exception: csrf = ""
    return {"error": error, "theme": request.cookies.get("theme", "system"), "sso": _sso_opts(), "ent_oidc": _ent_oidc_opts(), "webauthn_enabled": _webauthn_enabled(), "csrf_token": csrf,
            "needs_setup": not q("SELECT 1 FROM users LIMIT 1"), "demo": _demo.login_context() if _demo is not None else None}

def _is_html_form_request(request: Request) -> bool:
    path = request.url.path or "/"
    if path.startswith("/api/"):
        return False
    accept = (request.headers.get("accept") or "").lower()
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype:
        return True
    if "text/html" in accept:
        return True
    if "application/json" in accept:
        return False
    return True  # browser-like default: do not show raw JSON

from starlette.exceptions import HTTPException as _StarletteHTTPException
from fastapi.exception_handlers import http_exception_handler as _default_http_exception_handler

_HTTP_TITLES = {400: "Please check your input", 401: "Sign in required", 403: "Not allowed", 404: "Not found", 409: "Conflict", 413: "Too large"}

def _is_browser_request(request: Request) -> bool:
    """Browser navigation or HTML form post (not API/OAuth/machine clients that ask for JSON)."""
    path = request.url.path or "/"
    if path.startswith(("/api/", "/oauth/")): return False
    accept = (request.headers.get("accept") or "").lower()
    if "application/json" in accept and "text/html" not in accept: return False
    ctype = (request.headers.get("content-type") or "").lower()
    return "text/html" in accept or "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype

@app.exception_handler(Exception)
async def _friendly_server_error(request: Request, exc: Exception):
    """Unexpected errors: browsers get a plain-language page with a reference; the traceback goes to the server log only."""
    import logging, secrets as _s, html as _h
    ref = _s.token_hex(4)
    logging.getLogger("mmit").exception("unhandled error ref=%s %s %s", ref, request.method, request.url.path)
    if not _is_browser_request(request):
        return JSONResponse({"detail": "Internal Server Error", "ref": ref}, status_code=500)
    body = ("<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Something went wrong · MMIT</title><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<style nonce='" + sec.csp_nonce() + "'>body{font-family:system-ui,sans-serif;background:#f6f7f9;color:#1d2330}}.err{background:#fdecec;border:1px solid #f3b5b5;padding:.8rem 1rem;border-radius:6px}.muted{color:#667}.btn{display:inline-block;padding:.45rem .9rem;border-radius:6px;background:#2457c5;color:#fff;text-decoration:none}.btn.sec{background:#e3e7ee;color:#1d2330}main{max-width:640px;margin:4rem auto;padding:0 1rem}</style></head>"
            "<body><main><h1>Something went wrong</h1>"
            "<div class='err'>MMIT hit an unexpected error and may not have finished this request. Check the record before trying again.</div>"
            f"<p class='muted'>Error 500 · reference <b>{_h.escape(ref)}</b> (an administrator can find the details in the server log under this reference).</p>"
            "<p><a class='btn' href='/'>Home</a></p></main></body></html>")
    return HTMLResponse(body, status_code=500)

@app.exception_handler(_StarletteHTTPException)
async def _friendly_http_error(request: Request, exc: _StarletteHTTPException):
    """Browser pages and form posts get a readable page (same status code) instead of raw {"detail": ...} JSON.
    API/OAuth and JSON clients keep FastAPI's JSON body."""
    if exc.status_code < 400 or not _is_browser_request(request):
        return await _default_http_exception_handler(request, exc)
    import html as _h
    detail = exc.detail if isinstance(exc.detail, str) else "The request could not be completed."
    title = _HTTP_TITLES.get(exc.status_code, "Something went wrong")
    if exc.status_code == 403 and detail.startswith("Needs one of groups:"):
        roles = ", ".join(dict.fromkeys(x.strip() for x in detail.split(":", 1)[1].split(",") if x.strip() and x.strip() != "Admin"))
        detail = f"This page is for these roles: {roles}. Ask a global administrator to add one of them to your account if you need it."
    elif exc.status_code == 404 and detail in ("Not Found", "Not found"):
        detail = "That page or record does not exist, or it belongs to a customer you do not have access to."
    ref = request.headers.get("referer") or ""
    host = request.headers.get("host") or ""
    back = ref if ref and host and (ref + "/").startswith(("http://" + host + "/", "https://" + host + "/")) else "/"
    body = (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{_h.escape(title)} · MMIT</title>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'><style nonce='" + sec.csp_nonce() + "'>body{font-family:system-ui,sans-serif;background:#f6f7f9;color:#1d2330}.err{background:#fdecec;border:1px solid #f3b5b5;padding:.8rem 1rem;border-radius:6px}.muted{color:#667}.btn{display:inline-block;padding:.45rem .9rem;border-radius:6px;background:#2457c5;color:#fff;text-decoration:none}.btn.sec{background:#e3e7ee;color:#1d2330}main{max-width:640px;margin:4rem auto;padding:0 1rem}</style></head>"
            f"<body><main><h1>{_h.escape(title)}</h1>"
            f"<div class='msg err'>{_h.escape(detail)}</div><p class='muted'>Error {exc.status_code}.</p>"
            f"<p><a class='btn' href='{_h.escape(back)}'>Go back</a> <a class='btn sec' href='/'>Home</a></p></main></body></html>")
    return HTMLResponse(body, status_code=exc.status_code, headers=getattr(exc, "headers", None))

@app.exception_handler(RequestValidationError)
async def _friendly_form_validation(request: Request, exc: RequestValidationError):
    """Never show raw FastAPI 422 JSON on HTML form routes (e.g. /login)."""
    if not _is_html_form_request(request):
        return await request_validation_exception_handler(request, exc)
    path = request.url.path or "/"
    msg = "Please check the form and try again."
    if path.startswith("/login") or path == "/setup/first-admin":
        tmpl = "first_admin.html" if path == "/setup/first-admin" else "login.html"
        return T.TemplateResponse(request, tmpl, _login_ctx(request, msg), status_code=400)
    # Bad id in the URL (e.g. /changes/new on GET) -> friendly 404; bad form post -> friendly 400. Same styled page as other errors.
    bad_path = any((e.get("loc") or ("",))[0] == "path" for e in exc.errors())
    if request.method == "GET" or bad_path:
        return await _friendly_http_error(request, _StarletteHTTPException(404, "Not found"))
    return await _friendly_http_error(request, _StarletteHTTPException(400, "Some fields were missing or not valid. Go back, check the form, and try again."))

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    from .p4 import banner as _bn
    g = _bn.gate(request, "/login")
    if g: return g
    if not q("SELECT 1 FROM users LIMIT 1"):
        return RedirectResponse("/setup/first-admin", 303)
    if _demo is not None:
        _auto = _demo.try_auto_enter(request)
        if _auto is not None:
            return _auto
    return T.TemplateResponse(request, "login.html", _login_ctx(request))

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    from . import authguard as ag
    from .p4 import banner as _bn
    if _bn.needs_ack(request):   # a direct POST cannot skip the consent banner
        return T.TemplateResponse(request, "login.html", _login_ctx(request, "Please read and acknowledge the sign-in notice first."), status_code=403)

    un = username.strip()[:128]
    wait = ag.blocked_seconds(request, un)
    if wait:
        ag.log_event("LOGIN_LOCKED", request, un)
        r = T.TemplateResponse(request, "login.html", _login_ctx(request, "Too many failed attempts. Try again later."), status_code=429)
        r.headers["Retry-After"] = str(wait)
        return r
    u = q("SELECT * FROM users WHERE username=?", (un,), one=True)
    ok = ag.verify_password(u, password)   # same bcrypt cost whether or not the account exists
    local_ok = bool(ok); reason = "bad_credentials"
    if not ok and q("SELECT v FROM settings WHERE k='ldap_enabled'", one=True) == {"v": "on"}:
        from .ldap_auth import ldap_login
        ok_u = ldap_login(username, password)
        if ok_u: u, ok = ok_u, True
    if ok and u.get("active", 1) == 0: ok, reason = False, "disabled"
    if ok and u.get("expires_at") and str(u["expires_at"])[:19] < now(): ok, reason = False, "expired"   # time-boxed (Auditor) account past its end date
    if ok and not ag.admin_ip_ok(request, u): ok, reason = False, "admin_network"
    if not ok:
        ag.register_failure(request, un, reason)
        return T.TemplateResponse(request, "login.html", _login_ctx(request, "Wrong username or password"), status_code=401)
    from .p4 import oidc as _ent_oidc
    if not _ent_oidc.local_password_allowed(u):
        _ent_oidc.audit_sso_required_block(request, u)
        return T.TemplateResponse(request, "login.html", _login_ctx(request, "Single sign-on is required for this account. Please sign in with SSO."), status_code=403)
    if local_ok:   # B-06: a password that no longer meets an explicit rule (or is past its age) forces a change; never blocks sign-in
        try:
            from .p4 import pwpolicy as _pp; _pp.on_login(u, password)
        except Exception:
            import logging; logging.getLogger("mmit").exception("password policy check at sign-in failed")
    # TOTP challenge when this account already opted in.
    # Tenant require_mfa (opt-in, default off) forces enrollment; it does not auto-enable TOTP.
    # Failure counters are NOT cleared before the code is accepted, or a stolen password would give unlimited code guesses.
    from .p4 import mfa as _mfa2
    if _mfa2.user_has_second_factor(u):   # TOTP or a WebAuthn security key (B-06)
        ag.new_session(request, mfa_uid=u["id"], mfa_ts=__import__("time").time())
        ag.log_event("LOGIN_PASSWORD_OK", request, un, next="mfa")
        return RedirectResponse("/login/mfa", 303)
    from .p4 import sessions as _ss_lim
    _rej, _lim = _ss_lim.would_reject(u["id"], u)
    if _rej:
        ag.log_event("LOGIN_REJECTED_LIMIT", request, un, limit=_lim)
        audit(u, f"session rejected: concurrent-session limit ({_lim}) reached for {u['username']} (policy=reject)")
        return T.TemplateResponse(request, "login.html", _login_ctx(request, "Maximum concurrent sessions reached for this account. Sign out of another session first."), status_code=403)
    ag.register_success(request, un)
    ag.new_session(request, uid=u["id"])   # fresh session id and login time; nothing from the pre-login cookie survives
    bind_session(request, u["id"])   # rbac-msp: tie the fresh session to the user's current access version
    sec.touch_session(request.session)
    ag.log_event("LOGIN_OK", request, un)
    audit(u, "login")
    try:
        from .p4.banner import record_login; record_login(request, u, "password")
    except Exception:
        pass
    try:
        from .p4 import mfa as _mfa
        if _mfa.user_needs_mfa_enroll(u):
            return RedirectResponse("/settings/mfa?msg=Your%20organization%20requires%20multi-factor%20authentication.%20Set%20it%20up%20to%20continue.", 303)
    except Exception:
        pass
    try:
        from .p4 import siteinfo as _si
        from .p4 import tenancy as _ten
        _ten.enrich_user(u)
        if _si.needs_legal_ack(u):
            return RedirectResponse("/legal?msg=Please%20acknowledge%20the%20legal%20notice%20to%20continue", 303)
    except Exception:
        pass
    return RedirectResponse("/catalog" if _nav.is_customer_only(u) and not _nav.has_no_role(u) else "/", 303)

@app.get("/setup/first-admin", response_class=HTMLResponse)
def first_admin_page(request: Request):
    if q("SELECT 1 FROM users LIMIT 1"):
        return RedirectResponse("/login", 303)
    return T.TemplateResponse(request, "first_admin.html", _login_ctx(request))

@app.post("/setup/first-admin")
def first_admin_save(request: Request, username: str = Form(...), name: str = Form(""), email: str = Form(""),
                     password: str = Form(...), password2: str = Form(...), mfa_optout: str = Form("")):
    if q("SELECT 1 FROM users LIMIT 1"):
        return RedirectResponse("/login", 303)
    un = username.strip()
    err = None
    if not un or not re.match(r"^[A-Za-z0-9._@-]{2,64}$", un):
        err = "Username must be 2–64 chars (letters, digits, . _ @ -)"
    elif password != password2:
        err = "Passwords do not match"
    else:
        err = sec.validate_new_password(password, un)
    if err:
        return T.TemplateResponse(request, "first_admin.html", _login_ctx(request, err), status_code=400)
    uid = ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
             (un, hashpw(password), name or un, email, "Admin"))
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('first_admin_done','1')")
    ex("UPDATE users SET pw_changed_ts=? WHERE id=?", (now(), uid))
    optout = mfa_optout == "1"   # B-06: MFA for administrators is on from the first run unless the installer acknowledges declining it
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('sec_require_mfa_admins',?)", ("off" if optout else "on",))
    from . import authguard as _ag; _ag.flush_cache()
    audit({"username": un}, "first-admin: MFA for administrators " + ("declined (installer acknowledged the risk)" if optout else "required (default)"))
    request.session["uid"] = uid; bind_session(request, uid)
    sec.touch_session(request.session)
    audit({"username": un}, "first-admin created (no default password shipped)")
    if not optout: return RedirectResponse("/settings/mfa?msg=Set%20up%20multi-factor%20authentication%20for%20this%20administrator%20account", 303)
    return RedirectResponse("/?msg=Admin%20account%20created", 303)

@app.get("/logout")
def logout(request: Request):
    from . import authguard as ag
    uid = request.session.get("uid")
    if uid:
        ag.revoke_session(request.session)   # the signed cookie itself stops working, not just the browser's copy
        ag.log_event("LOGOUT", request, (q("SELECT username FROM users WHERE id=?", (uid,), one=True) or {}).get("username", ""))
    request.session.clear(); return RedirectResponse("/login?logged_out=1" if (_demo is not None and _demo.demo_auto_enter()) else "/login", 303)

# ---------- dashboard ----------
@app.get("/", response_class=HTMLResponse)
def home(request: Request, u=Depends(user)):
    assets = q("SELECT * FROM assets")
    st = {k: sum(1 for a in assets if a["status"] == k) for k in ("up", "warn", "down", "unknown")}
    eol = {c: sum(1 for a in assets if eol_color(a["eol_date"]) == c) for c in ("green", "yellow", "red")}
    vul = q("""SELECT SUM(CASE WHEN c.kev=1 AND ac.confidence IN ('confirmed','scanner') THEN 1 ELSE 0 END) kev, SUM(CASE WHEN c.kev=1 AND ac.confidence='possible' THEN 1 ELSE 0 END) kev_possible,
               SUM(CASE WHEN c.cvss>=9 AND ac.confidence!='possible' THEN 1 ELSE 0 END) crit, COUNT(*) total FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.status='Open'""", one=True)
    tickets = q("SELECT * FROM tickets WHERE status NOT IN ('Resolved','Closed')")
    breached = sum(1 for t in tickets if sla_info(t)[0] == "red")
    from . import content as _content
    comp = _content.checklist_summary()  # device checklists (CIS/STIG/...) are the one source for compliance numbers
    pct = comp["pct"] or 0
    changes = q("SELECT * FROM changes WHERE status IN ('Pending Approval','Approved','Scheduled') ORDER BY start LIMIT 5")
    eol_cost = sum((a["cost"] or 0) for a in assets if eol_color(a["eol_date"]) in ("red", "yellow"))
    # Device health uses the same rules as the Monitoring list: a saved "up" with no agent/API/SSH/SNMP is not health.
    from . import monlist as _ml
    mon = [_ml.derive(r) for r in q(_ml.SQL)]
    mst = {k: sum(1 for r in mon if r["status"] == k) for k in _ml.STATUSES}
    seen = [r["last_seen"] for r in mon if r["methods"] and r["last_seen"] and not r["demo"]]
    demo_n = sum(1 for a in assets if a.get("demo"))
    setup = None
    if u.get("is_platform_admin"):
        try:
            from .p4 import onboard as _ob; setup = _ob.checklist_progress(u)
        except Exception: setup = None
    first_visit = not q("SELECT 1 FROM audit WHERE who=? AND action='login' LIMIT 1", (u["username"],))
    exec_ = _home_exec(u, mst, comp)
    isso_ = None
    from . import rolehome as _rh
    if _rh.is_isso_home(u):
        try:
            isso_ = _rh.isso_snapshot(u)
        except Exception: isso_ = None   # fall back to the standard Home rather than fail the landing page
    return render(request, "dashboard.html", u, greeting="Welcome to MMIT" if first_visit else "Welcome back", st=st, mst=mst, last_check=max(seen) if seen else None, demo_n=demo_n, setup=setup,
                  as_of=dt.datetime.now().strftime("%Y-%m-%d %H:%M"), vul=vul, tickets=tickets, breached=breached, pct=pct, comp=comp, eol=eol,
                  changes=changes, eol_cost=eol_cost, ex_=exec_, isso_=isso_, alerts_=q("SELECT * FROM alerts ORDER BY id DESC LIMIT 6"), n_assets=len(assets), sh_=_start_here(u), **_p2_tiles())

def _start_here(u):
    try:
        from . import starthere as _sh; return _sh.for_user(u, app)
    except Exception:
        return None

def _home_exec(u, mst, comp):
    """Executive Home (0.36.0): the four health numbers, the patch backlog and the 4-step Getting Started state."""
    out = {"np_pending": 0, "np_devices": 0, "srv_pending": 0, "srv_n": 0, "comp_fail": 0, "steps": [], "show_start": False}
    try:
        from .p4 import netpatch as _np
        rows = _np.devices(); out["np_devices"] = len(rows)
        out["np_pending"] = sum(1 for r in rows if r["compliance"] in ("Behind Baseline", "Update Available"))
    except Exception: pass
    try:
        from .p4 import patching as _pt
        srv = _pt.servers(); out["srv_n"] = len(srv)
        out["srv_pending"] = sum(1 for r in srv if int(r.get("pending_total") or 0) > 0)
    except Exception: pass
    try: out["comp_fail"] = q("SELECT COUNT(*) n FROM findings WHERE status='Open' AND COALESCE(kind,'vuln')='compliance'", one=True)["n"] + int(comp.get("f") or 0)
    except Exception: out["comp_fail"] = int(comp.get("f") or 0)
    if u.get("is_platform_admin"):
        def n(sql):
            try: return (q(sql, one=True) or {}).get("n", 0) or 0
            except Exception: return 0
        real = n("SELECT COUNT(*) n FROM assets WHERE COALESCE(demo,0)=0")
        monitored = n("SELECT COUNT(*) n FROM agents WHERE revoked=0") + n("SELECT COUNT(*) n FROM assets WHERE (snmp_v3 IS NOT NULL AND snmp_v3!='') OR snmp_cred_id IS NOT NULL") + n("SELECT COUNT(*) n FROM device_creds WHERE enabled=1")
        baseline = n("SELECT COUNT(*) n FROM network_patch_baselines") + n("SELECT COUNT(*) n FROM patch_groups")
        checked = n("SELECT COUNT(*) n FROM scan_jobs") + n("SELECT COUNT(*) n FROM checklist")
        out["steps"] = [dict(t="Add your devices", d="Add assets or import a CMDB CSV", h="/assets", done=bool(real)),
                        dict(t="Connect monitoring", d="Agent, API/SSH or SNMPv3 on a device", h="/monitoring", done=bool(monitored)),
                        dict(t="Set a patch baseline", d="Network target versions or a server patch group", h="/netpatch?tab=baselines", done=bool(baseline)),
                        dict(t="Run your first compliance check", d="A scan or a CIS / STIG checklist", h="/scans", done=bool(checked))]
        dismissed = (q("SELECT v FROM settings WHERE k=?", (f"home_start_dismissed:{u['username']}",), one=True) or {}).get("v")
        out["show_start"] = not dismissed and not all(s["done"] for s in out["steps"])
    return out

@app.post("/home/getting-started/dismiss")
def home_start_dismiss(u=Depends(user)):
    ex("INSERT INTO settings(k,v) VALUES(?, '1') ON CONFLICT(k) DO UPDATE SET v='1'", (f"home_start_dismissed:{u['username']}",))
    return RedirectResponse("/", 303)

@app.post("/home/start-here/tick")
def home_start_here_tick(key: str = Form(""), done: str = Form("1"), u=Depends(user)):
    from . import starthere as _sh
    _sh.tick(u, key[:80], done == "1")
    return RedirectResponse("/#start-here", 303)

@app.post("/home/start-here/hide")
def home_start_here_hide(u=Depends(user)):
    from . import starthere as _sh
    _sh.set_hidden(u, True); return RedirectResponse("/", 303)

@app.post("/home/start-here/show")
def home_start_here_show(u=Depends(user)):
    from . import starthere as _sh
    _sh.set_hidden(u, False); return RedirectResponse("/#start-here", 303)

@app.get("/search", response_class=HTMLResponse)
def global_search(request: Request, u=Depends(user)):
    """Search devices, tickets, changes and knowledge articles. Every query goes through the normal tenant SQL scope,
    so people only find records of customers they can open."""
    term = (request.query_params.get("q") or "").strip()[:100]
    res = {"Devices": [], "Tickets": [], "Changes": [], "Knowledge base": []}
    if len(term) >= 2:
        like = f"%{term}%"; num = int(re.sub(r"^(TKT|CHG)0*", "", term.upper())) if re.fullmatch(r"(?i)(TKT|CHG)?0*\d{1,9}", term) else -1; kterm = term.upper()
        res["Devices"] = [dict(href=f"/assets/{r['id']}", title=r["name"], sub=" · ".join(x for x in (r["ip"], r["vendor"], r["model"], r["site"]) if x))
                          for r in q("SELECT id, name, ip, vendor, model, site FROM assets WHERE name LIKE ? OR ip LIKE ? OR serial LIKE ? OR model LIKE ? ORDER BY name LIMIT 25", (like,) * 4)]
        if __import__("app.nav", fromlist=["x"]).is_business_only(u):   # E-00: business fields only, and no lookup by IP / serial
            from . import bizassets as _bz
            res["Devices"] = _bz.search_rows(term)
        tsql = ("SELECT id, title, status, priority, ticket_key FROM tickets WHERE (title LIKE ? OR id=? OR ticket_key=?) AND requester=? ORDER BY id DESC LIMIT 25"
                if _nav.is_customer_only(u) else
                "SELECT id, title, status, priority, ticket_key FROM tickets WHERE (title LIKE ? OR id=? OR ticket_key=?) ORDER BY id DESC LIMIT 25")
        res["Tickets"] = [dict(href=f"/tickets/{r['id']}", title=f"{r['ticket_key'] or 'TKT%07d' % r['id']} {r['title']}", sub=f"{r['priority']} · {r['status']}")
                          for r in q(tsql, (like, num, kterm) + ((u["username"],) if _nav.is_customer_only(u) else ()))]
        res["Changes"] = [dict(href=f"/changes/{r['id']}", title=f"{r['change_key'] or 'CHG%07d' % r['id']} {r['title']}", sub=r["status"])
                          for r in q("SELECT id, title, status, change_key FROM changes WHERE title LIKE ? OR id=? OR change_key=? ORDER BY id DESC LIMIT 25", (like, num, kterm))]
        res["Knowledge base"] = [dict(href=f"/kb/a/{r['id']}", title=r["title"], sub=r["kind"] or "")
                                 for r in q("SELECT id, title, kind FROM kb_articles WHERE (title LIKE ? OR tags LIKE ?) AND (status='Published' OR who=?) ORDER BY title LIMIT 25", (like, like, u["username"]))]
        _search_more(u, term, like, res)
    pages, actions = _search_pages_actions(u, term)
    res = {k: v[:5] for k, v in res.items()} if request.query_params.get("all") is None else res
    return render(request, "search.html", u, term=term, res=res, pages=pages, actions=actions, n=sum(len(v) for v in res.values()) + len(pages) + len(actions),
                  sections=[l for _k, l in _nav.R.SECTIONS])

# B-70 item 13: one search box answers pages (registry, role-correct), records and actions, in that order.
SEARCH_ACTIONS = [("/tickets/new", "New ticket"), ("/changes/new", "New change"), ("/kb/new", "New knowledge article"), ("/finance/procurement", "New purchase request"),
                  ("/assets", "Add asset"), ("/time", "Log time"), ("/contracts", "Add contract"), ("/proposals/capture", "Add opportunity")]
def _search_pages_actions(u, term):
    t = term.lower()
    if len(t) < 2: return [], []
    pages = [dict(href=p["h"], title=p["l"], sub=" › ".join(x for x in (p["s"], p["g"]) if x and x != p["l"]))
             for p in _nav.palette_items(u) if t in p["l"].lower() or t in (p["g"] or "").lower() or t in (p["s"] or "").lower()][:10]
    acts = [dict(href=h, title=l, sub="") for h, l in SEARCH_ACTIONS if t in l.lower() and _nav.can_open(u, h) and (_nav.R._ROUTES is None or h in _nav.R._ROUTES)
            and (h != "/assets" or not _nav.is_business_only(u))]
    return pages, acts

def _search_more(u, term, like, res):
    """Contracts, opportunities, purchase requests and findings, each only when the user may open its list page and through the
    same tenant scope as that page (q() scopes fin_requests, fin_customer_contracts and assets; contracts also pass kcontracts.visible)."""
    co = lambda h: _nav.can_open(u, h)
    try:
        if co("/contracts"):
            from .p4 import kcontracts as _kc
            res["Contracts"] = [dict(href=f"/contracts/{k['id']}", title=k["name"] or f"Contract {k['id']}", sub=k.get("status") or "")
                                for k in q("SELECT * FROM fin_customer_contracts WHERE name LIKE ? ORDER BY name LIMIT 50", (like,)) if _kc.visible(u, k)][:25]
    except Exception: pass
    try:
        if co("/proposals/capture"):
            res["Opportunities"] = [dict(href=f"/proposals/{o['id']}/capture", title=f"{o['number'] or ''} {o['name']}".strip(), sub=o["stage"] or "")
                                    for o in q("SELECT id, number, name, stage FROM bd_opps WHERE name LIKE ? OR number LIKE ? ORDER BY id DESC LIMIT 25", (like, like))]
    except Exception: pass
    try:
        if co("/finance/procurement"):
            res["Purchase requests"] = [dict(href=f"/finance/requests/{r['id']}", title=f"{r['number']} {r['title']}", sub=r["status"] or "")
                                        for r in q("SELECT id, number, title, status FROM fin_requests WHERE title LIKE ? OR number LIKE ? ORDER BY id DESC LIMIT 25", (like, like))]
    except Exception: pass
    try:
        if co("/findings") and not _nav.is_business_only(u) and not _nav.is_customer_only(u):
            res["Findings"] = [dict(href=f"/findings/{r['id']}", title=r["title"], sub=" · ".join(x for x in (r["severity"], r["status"]) if x))
                               for r in q("SELECT f.id, f.title, f.severity, f.status FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.title LIKE ? ORDER BY f.id DESC LIMIT 25", (like,))]
    except Exception: pass

def _p2_tiles():
    from . import main_p2 as p2, certs as _c, cloud as _cl
    cs = q("SELECT not_after FROM certs WHERE not_after IS NOT NULL")
    cc = {k: sum(1 for c in cs if _c.color(c["not_after"]) == k) for k in ("red", "yellow")}
    recs = _cl.recommendations(); since = (dt.date.today() - dt.timedelta(days=29)).isoformat()
    cloud30 = q("SELECT COALESCE(SUM(cost),0) s FROM cloud_costs WHERE day>=?", (since,), one=True)["s"]
    ren = q("SELECT COUNT(*) n FROM contracts WHERE renewal_date BETWEEN date('now') AND date('now','+90 days')", one=True)["n"]
    circ = p2.circuits_all(); fnd = q("SELECT COUNT(*) n FROM findings WHERE status='Open' AND severity IN ('Critical','High','CAT I')", one=True)["n"]
    fk = {r["k"]: r["n"] for r in q("SELECT COALESCE(kind,'vuln') k, COUNT(*) n FROM findings WHERE status='Open' GROUP BY k")}
    lastscan = q("SELECT id, name, status, finished FROM scan_jobs ORDER BY id DESC LIMIT 1", one=True)
    return dict(fk=fk, lastscan=lastscan, cert_c=cc, cloud30=cloud30, save=sum(r[3] or 0 for r in recs), ren=ren, circ_down=sum(1 for c in circ if c["color"] == "red"), n_circ=len(circ), fnd=fnd,
                trends=p2.sla_trends(), jobs_wait=q("SELECT COUNT(*) n FROM ansible_jobs WHERE status LIKE 'Queued%' OR status LIKE 'Waiting%'", one=True)["n"],
                cases_open=q("SELECT COUNT(*) n FROM vendor_cases WHERE status NOT LIKE 'Closed%'", one=True)["n"])

# ---------- CMDB ----------
ASSET_FIELDS = ["name", "type", "vendor", "model", "os_version", "serial", "ip", "site", "owner_group", "eol_date", "cost", "hw_eol_date", "os_eol_date"]
from .listquery import Col as lq_Col
ASSET_COLS = [("name", "Name"), lq_Col("type", "Type", "enum"), ("vendor", "Vendor"), ("model", "Model"), ("serial", "Serial"), ("ip", "IP"), ("site", "Site"), lq_Col("owner_group", "Owner", "enum"),
              lq_Col("status", "Status", sortable=False, filterable=False), ("eol_date", "EOL", "date"), ("cost", "Cost", "money"), ("vulns", "Open CVEs", "int"), ("kev", "KEV", "int")]
@app.get("/assets", response_class=HTMLResponse)
def assets(request: Request, s: str = "", msg: str = "", u=Depends(user)):
    if s and "q" not in request.query_params:    # the old ?s= search box is now the shared keyword search
        qs = dict(request.query_params); qs["q"] = qs.pop("s"); return RedirectResponse("/assets?" + __import__("urllib.parse").parse.urlencode(qs), 303)
    from . import listview
    base = ("SELECT a.*, (SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND ac.status='Open') vulns, "
            "(SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND c.kev=1 AND ac.status='Open') kev FROM assets a")
    from . import snmpv3 as _v3
    from . import monlist as _ml
    not_polled = [r for r in (_ml.derive(x) for x in q(_ml.SQL)) if r["status"] == "Not polled"]
    only_np = request.query_params.get("not_polled") == "1"
    base_args = []
    if only_np:
        base = ("SELECT a.*, (SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND ac.status='Open') vulns, "
                "(SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND c.kev=1 AND ac.status='Open') kev "
                "FROM assets a WHERE a.id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))")
        base_args = [json.dumps([int(r["id"]) for r in not_polled])]
    L = listview.build(request, base, base_args, ASSET_COLS, "name", "asc", me=u["username"])
    ids = [r["id"] for r in L["rows"]]
    live = {r["id"]: r for r in (_ml.derive(x) for x in q(_ml.SQL + f" WHERE a.id IN ({','.join('?' * len(ids))})", ids))} if ids else {}
    try: last_sync = (q("SELECT MAX(finished) f FROM cmdb_sync_runs WHERE status='done'", one=True) or {}).get("f")   # B-70: sync folded into All assets
    except Exception: last_sync = None
    return render(request, "assets.html", u, L=L, s=s, msg=msg, live=live, snmp_needs_v3=_v3.needs_v3_assets(), snmp_v2c_migrated=_v3.migrated_count(),
                  last_sync=(last_sync or "")[:16].replace("T", " ") or None, not_polled=not_polled, only_not_polled=only_np)

def _asset_live(aid):
    """Live-check status for one asset, same rules as the Monitoring list (tenant scope applies through assets)."""
    from . import monlist as _ml
    r = q(_ml.SQL + " WHERE a.id=?", (aid,))
    return _ml.derive(r[0]) if r else None

@app.get("/assets/{aid}", response_class=HTMLResponse)
def asset_detail(request: Request, aid: int, u=Depends(user), msg: str = "", lifecycle_preview: int = 0, ip: str = ""):
    if aid == 0:
        from . import snmpv3 as _v3
        from .p4 import tenancy as _ten
        plat = u.get("is_platform_admin")
        sc = None if plat else (_ten.scope_for_user(u["username"]) or {})
        orgs = [o for o in _ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if plat or o["id"] in (sc.get("allowed") or set())]
        pre = {"id": 0}
        try:   # ?ip= prefills the address (GET link from the SNMP traps page); display only, saving keeps its own checks
            if ip: pre["ip"] = str(ipaddress.ip_address(ip.strip()))
        except ValueError: pass
        return render(request, "asset.html", u, a=pre, vulns=[], metrics=[], life=None, can_write_life=False, msg=msg, new_orgs=orgs, new_plat=plat,
                      snmp_view={}, snmp_profiles=_v3.profiles_for_org(None), snmp_can_poll=False,
                      timeline=[], appliance=False, creds=[], agent=None, ents=[], ips=[], certs_=[], circuits_=[])
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    v = q("SELECT c.*, ac.status ast, ac.patch_date, ac.confidence, ac.bod_due, ac.bod_rule FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=? ORDER BY ac.confidence='possible', c.kev DESC, c.cvss DESC", (aid,))
    m = q("SELECT * FROM metrics WHERE asset_id=? ORDER BY id DESC LIMIT 60", (aid,))
    from .main_p2 import timeline
    from .agentless import is_appliance
    ex_ = dict(timeline=timeline(asset_id=aid) if a.get("id") else [], appliance=is_appliance(a) if a.get("id") else False,
               creds=q("SELECT * FROM device_creds WHERE asset_id=?", (aid,)), agent=q("SELECT * FROM agents WHERE asset_id=? AND revoked=0", (aid,), one=True),
               ents=q("SELECT e.*, v.name vname FROM entitlements e JOIN vendors v ON v.id=e.vendor_id WHERE e.asset_id=?", (aid,)),
               ips=q("SELECT i.ip, s.cidr, s.vlan_id FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id WHERE i.asset_id=?", (aid,)),
               certs_=q("SELECT id,name,not_after FROM certs WHERE asset_id=?", (aid,)), circuits_=q("SELECT id,carrier,circuit_id FROM circuits WHERE asset_id=?", (aid,)))
    if a.get("id"):
        from . import content as _ct
        from .compliance import linux_scans as _ls
        ex_.update(lprofiles=_ls.profile_rows(aid), scan=q("SELECT * FROM asset_scan WHERE asset_id=?", (aid,), one=True), ports=q("SELECT * FROM asset_ports WHERE asset_id=? ORDER BY port", (aid,)),
                   afind=q("SELECT id,title,severity,kind,status,last_seen FROM findings WHERE asset_id=? AND status='Open' ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 ELSE 2 END LIMIT 25", (aid,)),
                   fcount={r["severity"]: r["n"] for r in q("SELECT severity, COUNT(*) n FROM findings WHERE asset_id=? AND status='Open' GROUP BY severity", (aid,))},
                   fws=[dict(f, sc=_ct.score(aid, f["id"])) for f in q("SELECT f.* FROM frameworks f JOIN asset_frameworks x ON x.framework_id=f.id WHERE x.asset_id=? ORDER BY f.kind, f.name", (aid,))],
                   achanges=q("SELECT DISTINCT c.* FROM changes c JOIN change_items x ON x.change_id=c.id WHERE x.kind='asset' AND x.ref_id=? ORDER BY COALESCE(c.start,'9999') DESC", (aid,)),
                   npkgs=q("SELECT COUNT(*) n FROM asset_packages WHERE asset_id=?", (aid,), one=True)["n"])
        try:
            _tl = q("SELECT proto, bind_addr, port, pid, process_name FROM agent_listeners WHERE asset_id=? ORDER BY CASE WHEN bind_addr IN ('0.0.0.0','::','*') THEN 0 ELSE 1 END, port ASC LIMIT 25", (aid,))
            _tn = []
            for _r in q("SELECT iface, mac, state, cidrs_json, mtu FROM agent_nics WHERE asset_id=? ORDER BY iface LIMIT 16", (aid,)):
                _d = dict(_r)
                try: _d["cidrs"] = json.loads(_d.get("cidrs_json") or "[]")
                except Exception: _d["cidrs"] = []
                _tn.append(_d)
            _tr = q("SELECT destination, gateway, iface FROM agent_routes WHERE asset_id=? ORDER BY id LIMIT 25", (aid,))
            _th = q("SELECT kind, principal, detail, severity FROM agent_hygiene WHERE asset_id=? ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, id LIMIT 25", (aid,))
            _tc = q("SELECT path, subject, not_after, days_left FROM agent_local_certs WHERE asset_id=? ORDER BY days_left ASC LIMIT 16", (aid,))
            _ts = q("SELECT pkg_manager, pkg_count, collected_ts FROM agent_sbom_snapshots WHERE asset_id=?", (aid,), one=True)
            ex_["ag_tel"] = {"listeners": _tl, "nics": _tn, "routes": _tr, "hygiene": _th, "local_certs": _tc, "sbom": dict(_ts) if _ts else None, "has_data": bool(_tl or _tn or _tr or _th or _tc or _ts)}
        except Exception:
            ex_["ag_tel"] = None
        from .compliance import control_artifacts as _ca
        if _ca.can_read(u):   # B-74 Compliance tab: only for the compliance readers (hidden, never grayed out)
            try: _cr, _ce = _ca.device_controls(aid), ""
            except Exception as _e: _cr, _ce = [], f"Compliance results could not be read ({type(_e).__name__})."
            try:
                from .compliance import devicecomp as _dcm
                _dr = _dcm.device_rows(aid)
            except Exception as _e: _dr, _ce = [], _ce or f"Compliance results could not be read ({type(_e).__name__})."
            from .p4.comphub import can_export as _cmp_can_export
            ex_.update(cmp_can=True, cmp_can_export=_cmp_can_export(u), cmp_rows=_cr, cmp_sum=_dcm.summary(_dr) if _dr else _ca.summary(_cr), cmp_order=_ca.STATUS_ORDER, cmp_error=_ce, cmp_all=_dr,
                       cmp_action=[r for r in _dr if r["action"]], cmp_rest=[r for r in _dr if not r["action"]])
    life = None; can_write_life = False
    try:
        from .p4 import lifecycle as _lc
        life = _lc.asset_page_lifecycle(aid, a)
        can_write_life = _lc._can_write(u, a)
        # If a specific preview was just created, keep it first in the pending list
        if life and lifecycle_preview:
            pend = [p for p in life["pending"] if p["id"] == lifecycle_preview]
            rest = [p for p in life["pending"] if p["id"] != lifecycle_preview]
            if pend:
                life["pending"] = pend + rest
    except Exception:
        life = None
        can_write_life = False
    from . import snmpv3 as _v3
    snmp_view = _v3.public_view(_v3.asset_cfg(a) or _v3.decrypt(a.get("snmp_v3"))) if a else {}
    snmp_profiles = _v3.profiles_for_org(a.get("org_id") if a else None)
    snmp_trap_view = _v3.public_view(_v3.trap_cfg(dict(a, snmp_v3=None, snmp_cred_id=None))) if a and (a.get("snmp_trap_v3") or a.get("snmp_trap_cred_id")) else {}
    return render(request, "asset.html", u, detail_name=(a.get("name") or None) if a else None, live_status=_asset_live(aid), snmp_trap_view=snmp_trap_view, a=a, vulns=v, metrics=list(reversed(m)), life=life, can_write_life=can_write_life, msg=msg,
                  snmp_view=snmp_view, snmp_profiles=snmp_profiles, snmp_can_poll=_v3.can_poll(a) if a else False, **ex_)

@app.post("/assets/save")
async def asset_save(request: Request, u=Depends(user)):
    require(u, "Network", "Server")
    f = await request.form(); aid = int(f.get("id") or 0)
    vals = [f.get(k) or None for k in ASSET_FIELDS]
    vals[ASSET_FIELDS.index("cost")] = float(f.get("cost") or 0)
    from .p4 import tenancy as _ten
    if aid:
        # UPDATE only touches in-scope rows via SCOPE_HOOK; verify visibility.
        if not q("SELECT id FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404, "Asset not found")
        if not u.get("is_platform_admin") and not _ten.can_write_tenant(u, q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)["org_id"]):
            raise HTTPException(403, "Read-only tenant role")
        ex("UPDATE assets SET name=?, type=?, vendor=?, model=?, os_version=?, serial=?, ip=?, site=?, owner_group=?, eol_date=?, cost=?, hw_eol_date=?, os_eol_date=? WHERE id=?", vals + [aid])
    else:
        oid = _ten.require_create_org(u, f.get("org_id")) if not u.get("is_platform_admin") else (int(f["org_id"]) if f.get("org_id") else None)
        if not u.get("is_platform_admin") and oid is None: raise HTTPException(400, "org_id is required")
        aid = ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,site,owner_group,eol_date,cost,hw_eol_date,os_eol_date,agent_token,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vals + [secrets.token_hex(16), oid])
    from . import snmpv3 as _v3
    try:
        _v3.save_asset_snmp(aid, f, org_id=None)
        _v3.save_asset_trap_snmp(aid, f)
    except ValueError as e:
        audit(u, f"saved asset {aid} {f.get('name')} (SNMPv3 rejected)")
        from urllib.parse import quote
        return RedirectResponse(f"/assets/{aid}?msg={quote(str(e))}", 303)
    try:
        from .p4 import lifecycle as _lc
        virt = 1 if str(f.get("is_virtual") or "") in ("1", "on", "true") else 0
        ex("UPDATE assets SET is_virtual=? WHERE id=?", (virt, aid))
        row = q("SELECT * FROM assets WHERE id=?", (aid,), one=True) or {}
        today = __import__("datetime").date.today().isoformat()
        # typed dates that changed vs stored meta → mark as manual (do not invent sources)
        for col, tier, upd_sql in (
            ("hw_eol_date", "hw_eol_tier", "UPDATE assets SET hw_eol_source=?, hw_eol_tier=?, hw_eol_checked_at=? WHERE id=?"),
            ("os_eol_date", "os_eol_tier", "UPDATE assets SET os_eol_source=?, os_eol_tier=?, os_eol_checked_at=? WHERE id=?"),
        ):
            newd = (f.get(col) or "").strip() or None
            if newd and newd != row.get(col) and not row.get(tier):
                ex(upd_sql, ("manual entry", "manual", today, aid))
        row = q("SELECT * FROM assets WHERE id=?", (aid,), one=True) or {}
        ov = _lc.overall_eol(row)
        if ov:
            ex("UPDATE assets SET eol_date=? WHERE id=?", (ov, aid))
        elif virt:
            # virtual with no OS date: leave eol_date as-is unless it was hardware-only
            pass
    except Exception:
        pass
    if "public_exposed" in f:
        try:
            from .p4 import bod2604 as _bod; _bod.save_exposure(u, aid, f.get("public_exposed"))
        except Exception: pass
    if "edge_device" in f:
        try:
            from .p4 import bod2602 as _b2; _b2.save_edge(u, aid, f.get("edge_device"))
        except Exception: pass
    audit(u, f"saved asset {aid} {f.get('name')}")
    if not int(f.get("id") or 0):
        from urllib.parse import quote
        return RedirectResponse(f"/assets/{aid}?msg=" + quote("Asset added. Next: connect it with a read-only API key, SSH account or SNMPv3 (Connect device) so MMIT can monitor it and back up its config."), 303)
    return RedirectResponse(f"/assets/{aid}?msg=Saved", 303)

@app.post("/assets/{aid}/delete")
def asset_delete(aid: int, u=Depends(user)):
    from .p4 import tenancy as _ten
    _ten.require_platform(u)
    if not q("SELECT id FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404, "Asset not found")
    ex("DELETE FROM assets WHERE id=?", (aid,)); ex("DELETE FROM asset_cves WHERE asset_id=?", (aid,)); audit(u, f"deleted asset {aid}")
    return RedirectResponse("/assets", 303)

@app.post("/assets/import")
async def asset_import(file: UploadFile = File(...), u=Depends(user)):
    require(u, "Network", "Server")
    text = (await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig"); n = 0
    for r in csv.DictReader(io.StringIO(text)):
        r = {k.strip().lower().replace(" ", "_"): (v or "").strip() for k, v in r.items() if k}
        if not r.get("name"): continue
        vals = [r.get(k) or None for k in ASSET_FIELDS]
        try: vals[ASSET_FIELDS.index("cost")] = float((r.get("cost") or "0").replace("$", "").replace(",", ""))
        except ValueError: vals[ASSET_FIELDS.index("cost")] = 0
        ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,site,owner_group,eol_date,cost,hw_eol_date,os_eol_date,agent_token) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vals + [secrets.token_hex(16)]); n += 1
    audit(u, f"imported {n} assets"); return RedirectResponse(f"/assets?imported={n}", 303)

@app.get("/assets.template.csv")
def asset_template(u=Depends(user)):
    return StreamingResponse(iter([",".join(ASSET_FIELDS) + "\nFW-EXAMPLE,Firewall,Palo Alto Networks,PA-440,PAN-OS 11.1,PA440X99,10.0.0.1,HQ,Network,2032-03-21,1200,2032-03-21,2027-05-03\n"]),
                             media_type="text/csv", headers={"Content-Disposition": "attachment; filename=asset_import_template.csv"})

# ---------- monitoring ----------
@app.get("/monitoring", response_class=HTMLResponse)
def monitoring(request: Request, u=Depends(user)):
    from . import monlist
    from . import snmpv3 as _v3
    return render(request, "monitoring.html", u, L=monlist.build(request.query_params), snmp_needs_v3=_v3.needs_v3_assets())

@app.get("/monitoring/export.csv")
def monitoring_csv(request: Request, u=Depends(user)):
    # Same scoped query, filters and sort as the list (all pages). Read-only; any signed-in user who can see the list.
    from . import monlist
    return Response(monlist.to_csv(monlist.build(request.query_params)), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=monitoring.csv", "Cache-Control": "no-store"})

@app.post("/monitoring/poll/{aid}")
def poll_now(aid: int, u=Depends(user)):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    from . import snmpv3 as _v3
    if a and _v3.can_poll(a): monitor.poll_asset(a)
    return RedirectResponse(f"/assets/{aid}", 303)

@app.post("/api/agent/ingest")
async def agent_ingest(request: Request, x_agent_token: str = Header(...)):
    from . import agents
    data = await request.json()
    g, aid = agents.auth(x_agent_token, request.client.host if request.client else None, data.get("version"))
    if not aid: raise HTTPException(401, "bad or revoked agent key")
    if g and isinstance(data.get("caps"), list): agents.set_caps(g["id"], data["caps"])
    agents.refresh_os(aid, data.get("os"))
    st = monitor.record(aid, "agent", {k: data.get(k) for k in ("cpu", "mem", "disk", "uptime", "hostname", "os")})
    extra = {}
    if data.get("platform") == "windows" or isinstance(data.get("services"), list):
        from .p4 import svcmon
        an = q("SELECT name FROM assets WHERE id=?", (aid,), one=True)
        if isinstance(data.get("services"), list): svcmon.record(aid, data["services"], an["name"] if an else "")
        extra["watch_services"] = svcmon.watch_list(aid)
    from .p4 import certmon
    if isinstance(data.get("certs"), list):
        try: certmon.record_agent(aid, data["certs"], "windows" if data.get("platform") == "windows" else "linux")
        except Exception: pass
    if data.get("platform") != "windows": extra["watch_cert_paths"] = certmon.watch_paths(aid)
    from .p4 import patching
    if isinstance(data.get("inventory"), dict):
        try: patching.record_inventory(aid, data["inventory"], data.get("platform"))
        except Exception: __import__("logging").getLogger("mmit").exception("agent inventory")
    extra.update(patching.agent_reply(aid))
    if isinstance(data.get("telemetry"), dict):
        try:
            from .p4 import agent_telemetry
            extra["telemetry_recorded"] = agent_telemetry.record_telemetry(aid, data["telemetry"], "windows" if data.get("platform") == "windows" else "linux")
        except Exception:
            __import__("logging").getLogger("mmit").exception("agent telemetry")
    try:
        pending_restarts = (q("SELECT COUNT(*) n FROM service_restart_jobs WHERE asset_id=? AND status='approved'", (aid,), one=True) or {}).get("n", 0)
        if pending_restarts:
            extra["service_restart_pending"] = int(pending_restarts)
    except Exception:
        pass
    return dict({"status": st}, **extra, **agents.rotate_reply(g))

@app.post("/api/snmp/ingest")
async def snmp_ingest(request: Request, x_agent_token: str = Header(...)):
    """For SNMP traps/relays or simulation: same token as the asset."""
    a = q("SELECT id FROM assets WHERE agent_token=?", (x_agent_token,), one=True)
    if not a: raise HTTPException(401, "bad token")
    body = await request.json()
    if isinstance(body, dict) and "trap" in body:   # trap relay (B-71): same pipeline as the UDP receiver; a metrics-shaped body alongside it is still recorded
        from . import traprx
        body = dict(body); res = traprx.relay_trap(a, body.pop("trap"))
        return {"status": monitor.record(a["id"], "snmp-relay", body) if body else None, "trap": res}
    return {"status": monitor.record(a["id"], "snmp-relay", body)}

@app.get("/agent/mmit_agent.py")
def agent_download(u=Depends(user)):
    return FileResponse(os.path.join(os.path.dirname(__file__), "..", "agent", "mmit_agent.py"), filename="mmit_agent.py")

# ---------- REST API (read) ----------
_EXPORT_HITS = {}
def _export_rate(u):
    """At most 10 exports or API reads per user per minute (429 after that)."""
    import time as _t, collections
    now_ = _t.time(); dq = _EXPORT_HITS.setdefault(u["username"], collections.deque())
    while dq and now_ - dq[0] > 60: dq.popleft()
    # isolated e2e servers (MMIT_E2E=1, scratch data dir) run many suites back to back as the same admin, so the
    # 10/min limit only applies there when a test asks for it (MMIT_EXPORT_RATE_E2E=1); production is unchanged
    lim = 10
    if os.environ.get("MMIT_E2E") == "1" and os.environ.get("MMIT_EXPORT_RATE_E2E") != "1": lim = 10 ** 6
    if len(dq) >= lim:
        audit(u, "report: rate limited"); raise HTTPException(429, "Too many exports: wait a minute and try again")
    dq.append(now_)

@app.get("/api/{name}")
def api_list(request: Request, name: str, u=Depends(user)):
    from . import reportreg
    reportreg.sync_legacy()
    if name not in reportreg.REGISTRY: raise HTTPException(404)
    exports.authorize(name, u)   # same rule as /export/<name>: audit is global-admin only; groups limit a report
    _export_rate(u)
    res = reportreg.run(reportreg.REGISTRY[name], {k: v for k, v in request.query_params.items() if k not in exports._FILTER_SKIP}, me=u["username"])
    audit(u, f"report: api key={name} rows={len(res.rows)}")
    return JSONResponse([{c.label: r.get(c.key) for c in res.cols} for r in res.rows], headers={"X-Export-Rows": str(len(res.rows)), **({"X-Export-Truncated": "1"} if res.truncated else {})})

# ---------- vulnerabilities ----------
@app.get("/vulns", response_class=HTMLResponse)
def vulns(request: Request, msg: str = "", u=Depends(user)):
    # Compliance phase 2: Known vulnerabilities merged into Vulnerabilities > By vulnerability. Same guard as before (signed-in staff;
    # the server gate applies the registry row), then a clean redirect that keeps the message.
    from urllib.parse import urlencode as _ue
    return RedirectResponse("/vulnerabilities" + ("?" + _ue({"msg": msg}) if msg else ""), 303)

@app.post("/vulns/sync-kev")
def sync_kev(u=Depends(user)):
    try: r = cve.kev_sync(); msg = f"CISA KEV synced: {r['kev_total']} known-exploited CVEs, {r['new_matches']} new matches to your assets"
    except Exception as e: msg = f"KEV sync failed (no internet?): {type(e).__name__}"
    audit(u, msg); return RedirectResponse(f"/vulns?msg={msg}", 303)

@app.post("/vulns/nvd/{aid}")
def nvd(aid: int, u=Depends(user)):
    key = (q("SELECT v FROM settings WHERE k='nvd_api_key'", one=True) or {}).get("v")
    try: r = cve.nvd_search(aid, key); msg = f"NVD search '{r['keyword']}': {r['cves']} CVEs linked"
    except Exception as e: msg = f"NVD search failed: {type(e).__name__} {str(e)[:80]}"
    audit(u, msg); return RedirectResponse(f"/vulns?msg={msg}", 303)

@app.post("/vulns/patch")
def schedule_patch(u=Depends(user), asset_id: int = Form(...), cve_id: str = Form(...), patch_date: str = Form(...)):
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)   # tenancy-scoped read
    if not a: raise HTTPException(404)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout) VALUES(?,?,?,?,?,?,?,?,?)",
             (f"Patch {cve_id} on {a['name']}", f"Remediate {cve_id}", "Normal", "Medium", u["username"], patch_date + " 22:00", patch_date + " 23:59", "Pending Approval", "Restore snapshot/previous image"))
    _add_approvals(cid, a["owner_group"] or "Server")
    ex("UPDATE asset_cves SET status='Patch Scheduled', patch_date=? WHERE asset_id=? AND cve_id=?", (patch_date, asset_id, cve_id))
    audit(u, f"scheduled patch {cve_id} on {a['name']} change {cid}"); return RedirectResponse(f"/changes/{cid}", 303)

@app.post("/vulns/status")
def vuln_status(u=Depends(user), asset_id: int = Form(...), cve_id: str = Form(...), status: str = Form(...), back: str = Form("")):
    if not q("SELECT id FROM assets WHERE id=?", (asset_id,), one=True): raise HTTPException(404)   # tenancy: only a visible device
    if status not in ("Open", "Patch Scheduled", "Patched", "Risk Accepted", "False Positive"): raise HTTPException(400, "bad status")
    ex("UPDATE asset_cves SET status=? WHERE asset_id=? AND cve_id=?", (status, asset_id, cve_id)); audit(u, f"{cve_id} on {asset_id} -> {status}")
    return RedirectResponse(back if back in ("/vulnerabilities", "/vulnerabilities/by-device") else "/vulnerabilities", 303)

# ---------- catalog & tickets ----------
TICKET_STATES = ["New", "In Progress", "Waiting", "Resolved", "Closed"]
TICKET_COLS = [("number", "Number"), ("ticket_type", "Type"), ("title", "Short description"), ("status", "State", "enum"), ("priority", "Priority", "enum", ("P1", "P2", "P3", "P4")), ("group_name", "Assignment group"), ("assignee", "Assigned to"), ("updated", "Updated", "datetime")]
@app.get("/tickets", response_class=HTMLResponse)
def tickets(request: Request, group: str = "", view: str = "list", msg: str = "", u=Depends(user)):
    cust_only = _nav.is_customer_only(u)
    req_u = u["username"] if cust_only else ""
    gq = request.query_params.get("queue") == "group" and not cust_only
    gs_j = ""
    if gq:
        from .p4 import itsmpolish as _pol
        gs_j = json.dumps(list(_pol.my_groups(u) or []))
    if view == "cards":
        if gq:
            rows = q("SELECT * FROM tickets WHERE (?='' OR requester=?) AND (?='' OR group_name=?) AND status NOT IN ('Resolved','Closed') AND COALESCE(assignee,'')='' AND group_name IN (SELECT value FROM json_each(?)) ORDER BY status IN ('Resolved','Closed'), priority, due", (req_u, req_u, group, group, gs_j))
        else:
            rows = q("SELECT * FROM tickets WHERE (?='' OR requester=?) AND (?='' OR group_name=?) ORDER BY status IN ('Resolved','Closed'), priority, due", (req_u, req_u, group, group))
        queue = q("SELECT group_name, COUNT(*) n, AVG((julianday('now','localtime')-julianday(created))*24) age FROM tickets WHERE status NOT IN ('Resolved','Closed') GROUP BY group_name")
        return render(request, "tickets.html", u, rows=rows, group=group, queue=queue, states=TICKET_STATES, msg=msg, gq=gq)
    from . import listview
    if gq:
        base = ("SELECT t.*, COALESCE(t.ticket_key, printf('TKT%07d', t.id)) number, COALESCE((SELECT MAX(ts) FROM ticket_notes n WHERE n.ticket_id=t.id), t.created) updated "
                "FROM tickets t WHERE (?='' OR t.requester=?) AND t.status NOT IN ('Resolved','Closed') AND COALESCE(t.assignee,'')='' AND t.group_name IN (SELECT value FROM json_each(?))")
        args = [req_u, req_u, gs_j]
    else:
        base = ("SELECT t.*, COALESCE(t.ticket_key, printf('TKT%07d', t.id)) number, COALESCE((SELECT MAX(ts) FROM ticket_notes n WHERE n.ticket_id=t.id), t.created) updated "
                "FROM tickets t WHERE (?='' OR t.requester=?)")
        args = [req_u, req_u]
    if group and not request.query_params.get("f_group_name"):
        return RedirectResponse("/tickets?f_group_name=" + __import__("urllib.parse").parse.quote("=" + group), 303)
    L = listview.build(request, base, args, TICKET_COLS, "updated", me=u["username"])
    return render(request, "tickets_list.html", u, L=L, msg=msg, states=TICKET_STATES, users=_assignable_users(u),
                  staff=not _nav.is_customer_only(u), gq=gq)

def _assignable_users(u):
    """Assignee choices. Global administrators: everyone. Tenant users: only people who share one of their customers
    (the users table is not tenant-scoped, so the full list would show other customers' staff)."""
    if u.get("is_platform_admin"): return q("SELECT username, name FROM users ORDER BY username")
    from .p4 import tenancy as ten
    allowed = sorted((ten.scope_for_user(u["username"]) or {}).get("allowed") or [])
    if not allowed: return [{"username": u["username"], "name": u.get("name")}]
    return ten.q_raw("SELECT DISTINCT x.username, x.name FROM users x JOIN org_members m ON m.username=x.username WHERE m.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY x.username", (json.dumps(allowed),))

TICKET_PRIORITIES = [("P1", "P1 — Critical: service down, no workaround"), ("P2", "P2 — High: major impact"), ("P3", "P3 — Moderate"), ("P4", "P4 — Low / request")]
@app.get("/tickets/new", response_class=HTMLResponse)
def ticket_new_form(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    from .p4 import tenancy as ten
    plat = u.get("is_platform_admin")
    orgs = ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if plat else [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in ((ten.scope_for_user(u["username"]) or {}).get("allowed") or set())]
    return render(request, "ticket_new.html", u, assets=q("SELECT id, name, ip, owner_group FROM assets ORDER BY name"), orgs=orgs, plat=plat,
                  grp_choices=[g for g in GROUPS if g not in ("Admin", "Customer", "HR")], prios=TICKET_PRIORITIES, asset_id=asset_id, msg=msg)

@app.post("/tickets/new")
def ticket_new_save(u=Depends(user), title: str = Form(...), description: str = Form(""), priority: str = Form("P3"), group_name: str = Form(""),
                    asset_id: str = Form(""), org_id: str = Form(""), ticket_type: str = Form("Incident"), impact: str = Form(""), urgency: str = Form(""),
                    service_id: str = Form("")):
    from .main_p2 import go
    from .p4 import itsm
    title = title.strip()[:150]
    if impact in itsm.IMPACTS and urgency in itsm.URGENCIES: priority = itsm.priority_for(impact, urgency)
    if not title: return go("/tickets/new", "A short description is required")
    if priority not in dict(TICKET_PRIORITIES): priority = "P3"
    from .main_p3 import _order_org
    from .main_p2 import _new_ticket
    aids = [int(asset_id)] if asset_id.isdigit() and int(asset_id) else []
    oid = _order_org(u, aids, org_id)
    a = q("SELECT owner_group FROM assets WHERE id=?", (aids[0],), one=True) if aids else None
    grp = group_name if group_name in GROUPS and group_name not in ("Admin", "Customer", "HR") else ((a or {}).get("owner_group") or "Network")
    tid = _new_ticket(title, description.strip()[:20000], priority, grp, u["username"], aids[0] if aids else None, None, org_id=oid)
    sid = None
    if service_id.isdigit():
        s = q("SELECT id, org_id FROM services WHERE id=?", (int(service_id),), one=True)
        if s and (s.get("org_id") is None or s.get("org_id") == oid): sid = s["id"]
    itsm.after_create(tid, ticket_type=ticket_type, impact=impact, urgency=urgency, service_id=sid, source="manual", who=u["username"])
    if priority == "P1": alerts.fire("P1", "critical", f"P1 ticket #{tid}: {title[:120]}", org_id=oid)
    k = itsm.key(q("SELECT id, ticket_key FROM tickets WHERE id=?", (tid,), one=True))
    from .p4 import pii_guard
    w = pii_guard.warn_text("ticket", title, description, who=u["username"])
    audit(u, f"new ticket {tid} {k}"); return go(f"/tickets/{tid}", f"{k} ({priority}) created" + (f". {w}" if w else ""))

@app.post("/tickets/bulk")
async def tickets_bulk(request: Request, u=Depends(user)):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    f = await request.form(); ids = [int(i) for i in f.getlist("ids") if str(i).isdigit()]; act = f.get("action", ""); back = f.get("back") or "/tickets"
    if not back.startswith("/tickets"): back = "/tickets"
    if not ids: return RedirectResponse(back + ("&" if "?" in back else "?") + "msg=Select+at+least+one+record", 303)
    n = 0
    for tid in ids:
        t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
        if not t: continue
        if act == "state" and f.get("status") in TICKET_STATES:
            st = f["status"]; ex("UPDATE tickets SET status=?, closed=?, updated_by=? WHERE id=?", (st, now() if st in ("Resolved", "Closed") else None, u["username"], tid)); m = f"status {t['status']}→{st} (bulk)"
        elif act == "assign" and (f.get("assignee") or f.get("group_name")):
            a, g = f.get("assignee") or t["assignee"], f.get("group_name") or t["group_name"]
            ex("UPDATE tickets SET assignee=?, group_name=?, updated_by=? WHERE id=?", (a, g, u["username"], tid)); m = f"assigned to {g} / {a or '—'} (bulk)"
        else: return RedirectResponse(back + ("&" if "?" in back else "?") + "msg=Choose+an+action", 303)
        ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], m, "system", "customer")); n += 1
    audit(u, f"bulk {act} on tickets {ids}")
    return RedirectResponse(back + ("&" if "?" in back else "?") + f"msg=Updated+{n}+ticket(s)", 303)

@app.post("/tickets/{tid}/update")
def ticket_update(tid: int, u=Depends(user), status: str = Form(...), assignee: str = Form(""), group_name: str = Form(...), note: str = Form(""), verify_findings: str = Form("")):
    if _nav.is_customer_only(u): raise HTTPException(403, "Customers add notes; staff change status")
    old = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    ex("UPDATE tickets SET status=?, assignee=?, group_name=?, closed=?, updated_by=? WHERE id=?", (status, assignee or None, group_name, now() if status in ("Resolved", "Closed") else None, u["username"], tid))
    sysmsg = "; ".join(x for x in [f"status {old['status']}→{status}" if old["status"] != status else "", f"routed to {group_name}" if old["group_name"] != group_name else "", f"assigned to {assignee}" if (old["assignee"] or "") != assignee else ""] if x)
    if sysmsg: ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], sysmsg, "system", "customer"))
    if note.strip(): ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], note.strip(), "note", "internal"))
    try:
        from .p4 import tenancy as _ten
        _ev = "ticket.updated"
        if old["status"] != status:
            if status in ("Resolved", "Closed"): _ev = "ticket.closed"
            elif old["status"] in ("Resolved", "Closed"): _ev = "ticket.reopened"
        _ten.emit(_ev, {"id": tid, "status": status, "old_status": old["status"], "assignee": assignee or None, "group_name": group_name}, org_id=old.get("org_id"))
    except Exception: pass
    if verify_findings and status in ("Resolved", "Closed"):
        from .main_p3 import ticket_findings_pending
        return ticket_findings_pending(tid, u, "")
    return RedirectResponse(f"/tickets/{tid}", 303)

# ---------- changes ----------
APPROVAL_FLOW = {"Normal": ["{owner}", "ISSO", "Admin"], "Standard": ["{owner}"], "Emergency": ["Admin"]}  # legacy reference; routing lives in p4/chgctl.authority
def _add_approvals(cid, owner):
    """approval steps from the change authority policy (type + risk; pre-authorized standard models get none)"""
    from .p4 import chgctl
    chgctl.set_steps(cid, owner)

CHANGE_STATES = ['Draft', 'Pending Approval', 'Approved', 'Scheduled', 'In Progress', 'Completed', 'Failed - Backed Out', 'Rejected', 'Cancelled']
CHANGE_COLS = [("number", "Number"), ("title", "Short description"), ("change_type", "Type", "enum"), ("status", "State", "enum"), ("risk", "Risk", "enum"), ("start", "Planned start", "datetime"),
               ("end", "Planned end", "datetime"), ("group_name", "Assignment group"), ("approval", "Approval")]
@app.get("/changes", response_class=HTMLResponse)
def changes(request: Request, view: str = "list", msg: str = "", u=Depends(user)):
    if view == "list":
        from . import listview
        base = ("SELECT c.*, COALESCE(c.change_key, printf('CHG%07d', c.id)) number, (SELECT group_name FROM change_approvals WHERE change_id=c.id ORDER BY step LIMIT 1) group_name, "
                "CASE WHEN c.status='Rejected' THEN 'Rejected' WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id AND decision='Rejected') THEN 'Rejected' "
                "WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id AND decision='Pending') THEN 'Requested: ' || (SELECT group_name FROM change_approvals WHERE change_id=c.id AND decision='Pending' ORDER BY step LIMIT 1) "
                "WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id) THEN 'Approved' ELSE 'Not yet requested' END approval FROM changes c")
        L = listview.build(request, base, [], CHANGE_COLS, "start", me=u["username"])
        return render(request, "changes_list.html", u, L=L, msg=msg, states=CHANGE_STATES)
    rows = q("SELECT c.*, (SELECT group_name FROM change_approvals WHERE change_id=c.id AND decision='Pending' ORDER BY step LIMIT 1) waiting FROM changes c ORDER BY COALESCE(start,'9999')")
    return render(request, "changes.html", u, rows=rows)

@app.get("/changes/new", response_class=HTMLResponse)
def change_new_form(request: Request, u=Depends(user)):
    """ServiceNow-style create form (registered before /changes/{cid} in main_p3)."""
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    from .p4 import tenancy as ten
    plat = u.get("is_platform_admin")
    orgs = ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if plat else [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in ((ten.scope_for_user(u["username"]) or {}).get("allowed") or set())]
    return render(request, "change_new.html", u, orgs=orgs, plat=plat, grp_choices=[g for g in GROUPS if g not in ("Admin", "Customer", "HR")])

@app.post("/changes/new")
def change_new(u=Depends(user), title: str = Form(...), description: str = Form(""), change_type: str = Form("Normal"), risk: str = Form("Medium"),
               start: str = Form(""), end: str = Form(""), owner_group: str = Form("Network"), backout: str = Form(""), org_id: str = Form(""),
               impl_plan: str = Form(""), test_plan: str = Form(""), draft: str = Form("")):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    from .main_p3 import _order_org
    from .p4 import chgctl
    oid = _order_org(u, [], org_id)
    change_type = change_type if change_type in ("Normal", "Standard", "Emergency") else "Normal"; risk = risk if risk in ("Low", "Medium", "High") else "Medium"
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,org_id,impl_plan,test_plan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (title, description, change_type, risk, u["username"], start.replace("T", " ") or None, end.replace("T", " ") or None, "Draft", backout, oid, impl_plan, test_plan))
    _add_approvals(cid, owner_group); audit(u, f"new change {cid}")
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if draft: return RedirectResponse(f"/changes/{cid}?msg=Saved+as+Draft", 303)
    err = chgctl.check_transition(c, "Pending Approval")
    if err: return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote("Saved as Draft. " + err), 303)
    ex("UPDATE changes SET status='Pending Approval' WHERE id=?", (cid,)); chgctl.after_transition(c, "Pending Approval", u["username"])
    return RedirectResponse(f"/changes/{cid}?msg=Submitted+for+approval", 303)

@app.post("/changes/bulk")
async def changes_bulk(request: Request, u=Depends(user)):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    f = await request.form(); ids = [int(i) for i in f.getlist("ids") if str(i).isdigit()]; back = f.get("back") or "/changes"
    if not back.startswith("/changes"): back = "/changes"
    sep = "&" if "?" in back else "?"
    if not ids: return RedirectResponse(back + sep + "msg=Select+at+least+one+record", 303)
    st = f.get("status")
    if f.get("action") != "state" or st not in CHANGE_STATES: return RedirectResponse(back + sep + "msg=Choose+an+action", 303)
    from . import remed
    for cid in ids: _change_for_write(u, cid)
    from .p4 import chgctl
    done, skipped = [], []
    for cid in ids:
        c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True); err = chgctl.check_transition(c, st)
        if err: skipped.append(f"#{cid}"); continue
        ex("UPDATE changes SET status=? WHERE id=?", (st, cid)); chgctl.after_transition(c, st, u["username"]); remed.on_change_status(cid, st, u["username"]); done.append(cid)
    audit(u, f"bulk change state {st} on {done}" + (f" (refused {skipped})" if skipped else ""))
    m = f"Updated {len(done)} change(s)" + (f"; {len(skipped)} not allowed by change policy ({', '.join(skipped)}), open each to see why" if skipped else "")
    return RedirectResponse(back + sep + "msg=" + __import__("urllib.parse").parse.quote(m), 303)

@app.post("/changes/{cid}/schedule")
def change_schedule(cid: int, u=Depends(user), start: str = Form(...), end: str = Form(...)):
    _change_for_write(u, cid)
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    from .p4 import chgctl
    s, e = start.replace("T", " "), end.replace("T", " ")
    fz = [f for f in chgctl.freezes_for(s, e)] if (q("SELECT change_type FROM changes WHERE id=?", (cid,), one=True) or {}).get("change_type") != "Emergency" else []
    ex("UPDATE changes SET start=?, end=? WHERE id=?", (s, e, cid)); audit(u, f"change {cid} window {s} to {e}")
    msg = f"Window overlaps change freeze '{fz[0]['name']}'; it can't be approved or started there" if fz else "Window saved"
    return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote(msg), 303)

def _change_for_write(u, cid):
    """Change must be visible to the caller (SCOPE_HOOK) and writable for tenants; else 404/403.
    change_approvals has no org column, so authorize via the parent change."""
    c = q("SELECT id, org_id FROM changes WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin"):
        from .p4 import tenancy as _ten
        _ten.require_org_access(u, c["org_id"], write=True) if c["org_id"] is not None else (_ for _ in ()).throw(HTTPException(404, "Not found"))
    return c

@app.post("/changes/{cid}/decide")
def change_decide(cid: int, u=Depends(user), decision: str = Form(...), comment: str = Form(""), password: str = Form("")):
    step = q("SELECT * FROM change_approvals WHERE change_id=? AND decision='Pending' ORDER BY step LIMIT 1", (cid,), one=True)
    if step and step["group_name"] == "Customer" and _nav.is_customer_only(u):
        # Allow a Customer user to decide a Customer approval step on their own org's change
        c_chk = q("SELECT id, org_id FROM changes WHERE id=?", (cid,), one=True)
        if not c_chk: raise HTTPException(404, "Not found")
    else:
        _change_for_write(u, cid)
    if not step: raise HTTPException(400, "Nothing pending")
    require(u, step["group_name"])
    if decision not in ("Approved", "Rejected"): raise HTTPException(400, "bad decision")
    from .p4 import chgctl
    c0 = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if c0["status"] in ("Cancelled", "Rejected"): return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote(f"This change is {c0['status']}; nothing to approve"), 303)
    if decision == "Approved":
        blk, _adv = chgctl.readiness(c0)
        if blk: return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote("Not ready for approval: " + "; ".join(blk)), 303)
    try: from .p4 import approvals as _ap
    except ImportError: _ap = None
    if _ap:
        _sig, _err = _ap.sign(u, password, "change", cid, f"step {step['step']} ({step['group_name']}) {decision}", comment)
        if _err:
            if "Separation of duties" in _err:
                audit(u, f"change {cid} self-approval refused (SoD)")
            return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote(_err), 303)
    ex("UPDATE change_approvals SET decision=?, approver=?, ts=?, comment=? WHERE id=?", (decision, u["username"], now(), comment, step["id"]))
    if c0["status"] == "Draft": ex("UPDATE changes SET status='Pending Approval', submitted_ts=COALESCE(submitted_ts, ?) WHERE id=?", (now(), cid))
    keep = chgctl.on_decided(cid, decision, u["username"])
    fully_approved = False
    nxt = None
    if keep: pass
    elif decision == "Rejected": ex("UPDATE changes SET status='Rejected' WHERE id=?", (cid,))
    elif not q("SELECT 1 FROM change_approvals WHERE change_id=? AND decision='Pending'", (cid,), one=True):
        fully_approved = True
        ex("UPDATE changes SET status='Approved' WHERE id=?", (cid,)); alerts.fire("CHANGE_APPROVED", "info", f"Change #{cid} fully approved", org_id=c0.get("org_id"))
        try:
            from .p4 import catfulfill as _cf
            _cf.on_change_approved(cid, actor=u["username"])
        except Exception: pass
    else:
        nxt = q("SELECT group_name, label FROM change_approvals WHERE change_id=? AND decision='Pending' ORDER BY step LIMIT 1", (cid,), one=True)
        alerts.fire("CHANGE_APPROVAL_REQUESTED", "info", f"Change #{cid} '{c0['title']}' needs approval from {nxt['label'] or nxt['group_name']}", org_id=c0.get("org_id"))
    try:
        from .p4 import tenancy as _ten
        _ten.emit("approval." + decision.lower(), {"change_id": cid, "step": step["step"], "group_name": step["group_name"], "decision": decision, "approver": u["username"], "fully_approved": fully_approved}, org_id=c0.get("org_id"))
        if nxt:
            _ten.emit("approval.requested", {"change_id": cid, "group_name": nxt["group_name"], "label": nxt.get("label") or nxt["group_name"]}, org_id=c0.get("org_id"))
    except Exception: pass
    audit(u, f"change {cid} step {step['step']} {decision}"); return RedirectResponse(f"/changes/{cid}", 303)

@app.post("/changes/{cid}/status")
def change_status(cid: int, u=Depends(user), status: str = Form(...), close_code: str = Form(""), close_notes: str = Form("")):
    _change_for_write(u, cid)
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
    if status not in CHANGE_STATES: raise HTTPException(400, "Unknown state")
    from .p4 import chgctl
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    err = chgctl.check_transition(c, status, close_code)
    if err: return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote(err), 303)
    if status == c["status"]: return RedirectResponse(f"/changes/{cid}", 303)
    ex("UPDATE changes SET status=? WHERE id=?", (status, cid)); audit(u, f"change {cid} status → {status}")
    chgctl.after_transition(c, status, u["username"], close_code, close_notes)
    try:
        from .p4 import tenancy as _ten
        _cev = {"Completed": "change.completed", "Failed - Backed Out": "change.failed", "Cancelled": "change.cancelled"}.get(status, "change.updated")
        _ten.emit(_cev, {"id": cid, "status": status, "old_status": c["status"], "close_code": close_code or None}, org_id=c.get("org_id"))
        if status == "Pending Approval":
            _nxt = q("SELECT group_name, label FROM change_approvals WHERE change_id=? AND decision='Pending' ORDER BY step LIMIT 1", (cid,), one=True)
            if _nxt:
                _ten.emit("approval.requested", {"change_id": cid, "group_name": _nxt["group_name"], "label": _nxt.get("label") or _nxt["group_name"]}, org_id=c.get("org_id"))
    except Exception: pass
    chgctl.sysnote(cid, u["username"], f"state {c['status']} → {status}" + (f" ({close_code or ('Successful' if status == 'Completed' else 'Backed out')})" if status in chgctl.CLOSED else ""))
    from . import remed
    r = remed.on_change_status(cid, status, u["username"])
    try:
        from .p4 import opsloop
        if opsloop.on_change_status(cid, status, u["username"]) and not (r and r[0]):
            return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote("Change completed: re-scanning the affected hosts; the result is written on the linked ticket"), 303)
    except ImportError: pass
    if r and r[0]: return RedirectResponse(f"/changes/{cid}?msg=Change+completed+%E2%80%94+verification+scan+%23{r[0]}+queued", 303)
    return RedirectResponse(f"/changes/{cid}?msg=" + __import__("urllib.parse").parse.quote(f"State: {status}"), 303)

@app.get("/calendar", response_class=HTMLResponse)
def calendar_view(request: Request, ym: str = "", u=Depends(user)):
    today = dt.date.today(); y, m = (map(int, ym.split("-")) if ym else (today.year, today.month))
    weeks = cal.Calendar(firstweekday=6).monthdatescalendar(y, m)
    ch = q("SELECT * FROM changes WHERE start IS NOT NULL AND substr(start,1,7)=?", (f"{y:04d}-{m:02d}",))
    from .p4 import itsmpolish as _pol
    # conflicts are computed over every change overlapping the displayed weeks (a change may start in the previous month)
    span = q("SELECT * FROM changes WHERE start IS NOT NULL AND end IS NOT NULL AND start <= ? AND end >= ?", (f"{weeks[-1][-1].isoformat()} 23:59", f"{weeks[0][0].isoformat()} 00:00"))
    conflicts = _pol.conflicts_map(span + [c for c in ch if c["id"] not in {x["id"] for x in span}])
    for c in ch: c["conflicts"] = conflicts.get(c["id"], [])
    by_day = {}
    for c in ch: by_day.setdefault(c["start"][:10], []).append(c)
    agenda = {}
    for c in sorted(ch, key=lambda c: (c["start"], c["id"])):
        if c["status"] not in ("Cancelled", "Rejected"): agenda.setdefault(c["start"][:10], []).append(c)
    prev = (dt.date(y, m, 1) - dt.timedelta(days=1)).strftime("%Y-%m"); nxt = (dt.date(y, m, 28) + dt.timedelta(days=7)).strftime("%Y-%m")
    fz = q("SELECT * FROM change_freeze WHERE start <= ? AND end >= ?", (f"{weeks[-1][-1].isoformat()} 23:59", f"{weeks[0][0].isoformat()} 00:00"))
    frozen = {d.isoformat(): [f["name"] for f in fz if f["start"][:10] <= d.isoformat() <= f["end"][:10]] for w in weeks for d in w}
    return render(request, "calendar.html", u, weeks=weeks, by_day=by_day, m=m, title=dt.date(y, m, 1).strftime("%B %Y"), prev=prev, nxt=nxt, today=today, frozen=frozen, agenda=agenda, freezes=fz, n_conflicts=sum(1 for c in ch if c["conflicts"]))

# ---------- compliance ----------
@app.get("/compliance", response_class=HTMLResponse)
def compliance(request: Request, u=Depends(user)):
    from .compliance import cstatus as _cst   # B-74: counts come from the one status rule (exceptions first), not from raw SQL sums
    res = q("SELECT r.asset_id, r.status, c.framework, c.control_id FROM compliance r JOIN controls c ON c.id=r.control_pk JOIN assets a ON a.id=r.asset_id")
    excs, fwc, perc = {}, {}, {}
    for r in res:
        e = excs.setdefault(r["asset_id"], _cst.exceptions_for(r["asset_id"]))
        stt = _cst.control_status([r["status"]], _cst.exceptions_matching(e, r["control_id"]))
        for bucket, k in ((fwc, r["framework"]), (perc, r["asset_id"])): bucket.setdefault(k, []).append(stt)
    def _c(states):
        c = _cst.counts(states); return dict(p=c["pass"], f=c["fail"], na=c["na"], nr=c["review"], ex=c["exception"])
    fw = [dict(framework=k, **_c(v)) for k, v in sorted(fwc.items(), key=lambda kv: str(kv[0]))]
    per = [dict(id=a["id"], name=a["name"], type=a["type"], **_c(perc.get(a["id"], []))) for a in q("SELECT id, name, type FROM assets")]
    per.sort(key=lambda d: (-d["f"], (d["name"] or "").lower()))
    return render(request, "compliance.html", u, fw=fw, per=per, controls=q("SELECT * FROM controls ORDER BY framework, control_id"))

@app.get("/compliance/{aid:int}", response_class=HTMLResponse)
def compliance_asset(request: Request, aid: int, u=Depends(user)):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    rows = q("""SELECT c.*, COALESCE(r.status,'Not Reviewed') status, r.who, r.ts FROM controls c LEFT JOIN compliance r ON r.control_pk=c.id AND r.asset_id=?
                WHERE c.device_type IN (?, 'Any') ORDER BY c.framework, c.control_id""", (aid, a["type"]))
    return render(request, "compliance_asset.html", u, a=a, rows=rows)

@app.post("/compliance/{aid:int}")
async def compliance_save(request: Request, aid: int, u=Depends(user)):
    require(u, "ISSO", "Network", "Server"); f = await request.form()
    for k, v in f.items():
        if k.startswith("c_"):
            ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,control_pk) DO UPDATE SET status=excluded.status, ts=excluded.ts, who=excluded.who",
               (aid, int(k[2:]), v, now(), u["username"]))
    audit(u, f"compliance updated asset {aid}"); return RedirectResponse(f"/compliance/{aid}?saved=1", 303)

@app.post("/compliance/{aid:int}/remediate/{pk}")
def remediate(aid: int, pk: int, u=Depends(user)):
    """Ansible hook: creates a change + writes a job file the Ansible runner picks up. Actual push is out of MVP scope."""
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); c = q("SELECT * FROM controls WHERE id=?", (pk,), one=True)
    os.makedirs(os.path.join(DATA_DIR, "ansible_queue"), exist_ok=True)
    job = {"asset": a["name"], "ip": a["ip"], "type": a["type"], "control": c["control_id"], "playbook": c["ansible_hook"], "requested_by": u["username"], "ts": now()}
    path = os.path.join(DATA_DIR, "ansible_queue", f"job_{aid}_{pk}_{int(dt.datetime.now().timestamp())}.json"); json.dump(job, open(path, "w"), indent=2)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout) VALUES(?,?,?,?,?,?,?)",
             (f"Remediate {c['framework']} {c['control_id']} on {a['name']}", json.dumps(job), "Standard", "Low", u["username"], "Draft", "Revert config backup"))
    _add_approvals(cid, a["owner_group"] or "Server"); audit(u, f"remediation job {path}")
    return RedirectResponse(f"/changes/{cid}", 303)

# ---------- exports ----------
@app.get("/export/{name}")
def export(request: Request, name: str, fmt: str = "csv", u=Depends(user)):
    exports.authorize(name, u); _export_rate(u); params = dict(request.query_params)
    resp = exports.export(name, fmt, params=params, who=u["username"])
    h = resp.headers
    audit(u, f"report: export key={name} fmt={fmt} rows={h.get('x-export-rows', '')} truncated={1 if h.get('x-export-truncated') else 0} sha={h.get('x-export-sha256', '')[:12]} filters="
             + "&".join(f"{k}={v}" for k, v in params.items() if k not in exports._FILTER_SKIP)[:200])
    return resp

@app.get("/reports", response_class=HTMLResponse)
def reports(request: Request, rq: str = "", cat: str = "", u=Depends(user)):
    """Report catalogue: only what this user may open (same rule as /export), alphabetical, searchable, grouped by category."""
    from . import reportreg
    allr = reportreg.all_for(u); rq = " ".join(rq.split())[:100]; cat = cat if cat in reportreg.CATEGORIES else ""
    def hit(d):
        h = " ".join([d.title, d.key, d.audience, d.category, " ".join(d.tags)]).lower()
        return all(w in h for w in rq.lower().split())
    shown = [d for d in allr if (not cat or d.category == cat) and (not rq or hit(d))]
    groups = [(c, [d for d in shown if d.category == c]) for c in reportreg.CATEGORIES]
    from .p4 import repcatalog as rc
    cat_rows = rc.catalog_for(u); favs = rc.favorites(u)
    for d in cat_rows: d["favorite"] = d["key"] in favs
    docs = [d for d in cat_rows if d["doc"] and (not cat or d["category"] == cat) and (not rq or rc.matches(d, rq))]
    fav_rows = [d for d in cat_rows if d["favorite"] and (not cat or d["category"] == cat) and (not rq or rc.matches(d, rq))]
    last = {}
    try:
        from .p4 import repsched as _rs
        for s_ in q("SELECT * FROM rs_schedules"):
            if _rs.visible(u, s_) and s_["last_run"] and (s_["report_key"] not in last or s_["last_run"] > last[s_["report_key"]][0]): last[s_["report_key"]] = (s_["last_run"], s_["last_status"])
    except Exception: last = {}
    return render(request, "reports.html", u, bycat=[g for g in groups if g[1]], total=len(allr) + len([d for d in cat_rows if d["doc"]]), shown=len(shown) + len(docs), rq=rq, cat=cat,
                  cats=[c for c in reportreg.CATEGORIES if any(d["category"] == c for d in cat_rows)], trends=__import__("app.main_p2", fromlist=["x"]).sla_trends(),
                  favs=favs, fav_rows=fav_rows, docs=docs, catalog=cat_rows, last_runs=last)

# ---------- admin ----------
@app.get("/settings", response_class=HTMLResponse)
def settings(request: Request, u=Depends(user)):
    require(u, "Admin")
    return render(request, "settings.html", u, s=alerts.get_settings(), users=q("SELECT * FROM users ORDER BY username"),
                  alerts_=q("SELECT * FROM alerts ORDER BY id DESC LIMIT 50"), audit=q("SELECT * FROM audit ORDER BY id DESC LIMIT 50"),
                  backups=sorted(os.listdir(os.path.join(DATA_DIR, "backups"))) if os.path.isdir(os.path.join(DATA_DIR, "backups")) else [])

SETTING_KEYS = ["smtp_host", "smtp_port", "smtp_user", "smtp_pass", "smtp_from", "smtp_tls", "alert_emails", "webhook_url", "splunk_hec_url", "splunk_hec_token",
                "nvd_api_key", "splunk_hec_verify", "ldap_enabled", "ldap_url", "ldap_base_dn", "ldap_user_dn_format", "ldap_group_map", "ldap_ca_file", "ldap_nested"]
@app.post("/settings")
async def settings_save(request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form()
    for k in SETTING_KEYS:
        if k in ("smtp_pass", "splunk_hec_token", "nvd_api_key") and not f.get(k): continue  # blank = keep existing secret
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, f.get(k, "")))
    audit(u, "settings saved")
    if f.get("splunk_hec_verify") == "0": audit(u, "SECURITY: Splunk HEC TLS certificate verification DISABLED (the HEC token can be intercepted on the path)")
    return RedirectResponse("/settings?saved=1", 303)

@app.post("/settings/test-alert")
def test_alert(u=Depends(user)):
    require(u, "Admin"); alerts.fire("TEST", "info", f"Test alert from {u['username']} at {now()}"); return RedirectResponse("/settings?tested=1", 303)

@app.post("/users/save")
def user_save(u=Depends(user), username: str = Form(...), name: str = Form(""), email: str = Form(""), groups: list[str] = Form([]), password: str = Form("")):
    # Settings user editor is global-admin only. Assigning the Admin group never sets platform_admin.
    require(u, "Admin")
    if not u.get("is_platform_admin"):
        raise HTTPException(403, "Global administrator only")
    ex_u = q("SELECT id, COALESCE(platform_admin,0) pa FROM users WHERE username=?", (username,), one=True)
    from .db import canon_groups; gl = canon_groups([str(g) for g in groups])
    if ex_u:
        ex("UPDATE users SET name=?, email=?, groups=? WHERE id=?", (name, email, ",".join(gl), ex_u["id"]))
        if password:
            err = sec.validate_new_password(password, username)
            if err: raise HTTPException(400, err)
            from .p4 import pwpolicy; pwpolicy.set_password(ex_u["id"], password)
        # Never flip platform_admin from group edits here — use /orgs/platform-admin.
    else:
        err = sec.validate_new_password(password, username)
        if err: raise HTTPException(400, err)
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", (username, hashpw(password), name, email, ",".join(gl)))
    audit(u, f"user saved {username} groups={gl}")
    from urllib.parse import quote
    has_org = q("SELECT 1 FROM org_members WHERE username=? LIMIT 1", (username,), one=True)
    m = f"User {username} saved." + ("" if has_org else " Next: give them access to a customer in Admin → Customers & API — until then they see no customer data.")
    return RedirectResponse(f"/settings?umsg={quote(m)}#users", 303)

@app.post("/backup")
def backup(u=Depends(user)):
    require(u, "Admin"); d = os.path.join(DATA_DIR, "backups"); os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f"itops_{dt.datetime.now():%Y%m%d_%H%M%S}.db")
    from . import db_backend
    db_backend.backup_file(DB_PATH, path)   # B-90: SQLCipher-safe when MMIT_DB_ENGINE=sqlcipher; plain sqlite3 otherwise
    # Ensure we only ever serve a file we just wrote under DATA_DIR/backups
    safe = sec.safe_under(d, os.path.basename(path))
    audit(u, f"backup {safe}"); return FileResponse(str(safe), filename=safe.name)

@app.post("/demo/wipe")
def wipe_demo(u=Depends(user)):
    require(u, "Admin")
    for sql_d in ("DELETE FROM tickets WHERE demo=1", "DELETE FROM changes WHERE demo=1"): ex(sql_d)
    ids = [a["id"] for a in q("SELECT id FROM assets WHERE demo=1")]
    for i in ids: ex("DELETE FROM asset_cves WHERE asset_id=?", (i,)); ex("DELETE FROM compliance WHERE asset_id=?", (i,)); ex("DELETE FROM metrics WHERE asset_id=?", (i,))
    for i in ids:
        for sql_d in ("DELETE FROM entitlements WHERE asset_id=?", "DELETE FROM switch_ports WHERE asset_id=?", "DELETE FROM findings WHERE asset_id=?", "DELETE FROM device_creds WHERE asset_id=?", "DELETE FROM agents WHERE asset_id=?"): ex(sql_d, (i,))
        ex("DELETE FROM vendor_cases WHERE asset_id=?", (i,)); ex("UPDATE ip_addrs SET asset_id=NULL WHERE asset_id=?", (i,))
    ex("DELETE FROM assets WHERE demo=1"); ex("DELETE FROM cves WHERE source='demo'")
    for sid in [r["id"] for r in q("SELECT id FROM subnets WHERE demo=1")]: ex("DELETE FROM ip_addrs WHERE subnet_id=?", (sid,))
    ex("DELETE FROM subnets WHERE demo=1"); ex("DELETE FROM ip_addrs WHERE note LIKE 'DEMO%'")
    for pid in [r["id"] for r in q("SELECT id FROM projects WHERE demo=1")]:
        ex("DELETE FROM raci WHERE project_id=?", (pid,)); ex("DELETE FROM tasks WHERE project_id=?", (pid,))
    for sql_d in ("DELETE FROM projects WHERE demo=1", "DELETE FROM certs WHERE demo=1", "DELETE FROM contracts WHERE demo=1", "DELETE FROM circuits WHERE demo=1", "DELETE FROM cloud_costs WHERE demo=1", "DELETE FROM cloud_resources WHERE demo=1", "DELETE FROM cloud_accounts WHERE demo=1"): ex(sql_d)
    ex("DELETE FROM entitlements WHERE contract_id LIKE 'DEMO%'")
    for un in [r["username"] for r in q("SELECT username FROM users WHERE username LIKE '%.demo'")]: ex("DELETE FROM users WHERE username=?", (un,))
    audit(u, "wiped demo data"); return RedirectResponse("/", 303)


# Phase 2 routes (imported last: main_p2 imports helpers from this module)
from .main_p2 import router as _p2
app.include_router(_p2)

# Phase 3 routes
from .main_p3 import router as _p3
app.include_router(_p3)

# Phase 4 modules (app/p4/*)
from . import p4 as _p4
_p4.register(app, T)
if _demo is not None:
    app.include_router(_demo.router)   # POST /demo/enter (404 unless MMIT_DEMO_MODE=1)
    T.env.globals["demo_mode_on"] = _demo.is_demo_mode
else:
    T.env.globals["demo_mode_on"] = lambda: False

def _iter_routes(routes, prefix=""):
    for r in routes:
        if type(r).__name__ == "_IncludedRouter":
            yield from _iter_routes(r.original_router.routes, prefix + (r.include_context.prefix or ""))
        elif hasattr(r, "path"):
            yield prefix + r.path, r
def bind_nav_routes():
    """B-70: the nav registry drops rows whose page has no GET route in this build (planned pages, stripped modules)."""
    from . import nav_registry as _nr
    _nr.bind_routes(p for p, r in _iter_routes(app.routes) if "GET" in (getattr(r, "methods", None) or ()))

# E-00: asset sub-routes that do not exist (e.g. /assets/<id>/config) answer 403, not 404, for business-only users.
@app.api_route("/assets/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def _biz_assets_catchall(rest: str, u=Depends(user)):
    raise HTTPException(404, "Not found")

bind_nav_routes()   # last: every router above is included
