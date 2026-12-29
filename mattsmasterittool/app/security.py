"""App-level security helpers: CSRF, password policy, headers/CSP, request limits, uploads, safe paths (sign-in lockouts: authguard.py).

Does not rotate existing passwords, sessions, or Fernet keys. Existing logins keep working.
"""
from __future__ import annotations
import os, re, time, secrets, hashlib, logging
import contextvars as _upload_context
from pathlib import Path
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse, HTMLResponse
from fastapi import HTTPException

log = logging.getLogger("mmit.security")

# ---- Password policy (NEW passwords only; checkpw unchanged) ----
PW_MIN = 12   # built-in default; the live rules come from app/p4/pwpolicy.py (setting, then profile parameter, then this default)
def validate_new_password(pw: str, username: str = "", user=None) -> str | None:
    """Return error message or None if OK. Does not apply to login of existing hashes. user = the account row when it exists (its MFA state picks the minimum length)."""
    if pw is None or pw == "":
        return "Password required"
    try:
        from .p4 import pwpolicy
        return pwpolicy.validate(pw, username, user)
    except ImportError:
        pass
    if len(pw) < PW_MIN:
        return f"Password must be at least {PW_MIN} characters"
    from . import pwhash
    if len(pw.encode()) > pwhash.max_password_bytes():
        return f"Password too long ({pwhash.max_password_bytes()} byte limit)"
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"[0-9]", pw):
        return "Password must include at least one letter and one digit"
    return None

# ---- CSRF (session double-submit) ----
CSRF_SESSION_KEY = "_csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
# Machine-to-machine routes only. Every exempt route authenticates with its own non-cookie credential
# (agent key header, push token header, URL token, client secret) and never reads the browser session, so a
# cross-site request carrying the user's cookie gains nothing. Browser/session routes under /api/* (saved views,
# pins, workspace, activity, monitoring thresholds/maintenance, audit verify, ...) are NOT exempt and need
# X-CSRF-Token (base.html patches window.fetch to send it). Requests carrying Authorization: Bearer are also
# exempt (a browser cannot attach that header cross-site without a CORS preflight we never allow).
# tests/test_api_csrf.py walks every mutating route and fails if an exempt route depends on the session user.
CSRF_EXEMPT_PREFIXES = (
    "/api/meraki/webhook/",  # Meraki webhook receiver (no session; URL token + sharedSecret checked in constant time)
    "/api/v1/integrations/chatops-itsm/pagerduty/webhook/",  # PagerDuty v3 webhook receiver (no session; HMAC-SHA256 verified in constant time)
    "/page/",  # on-call token ack links (no session; bearer is the URL token)
)
# Exact exempt (machine callbacks may POST without browser CSRF), alphabetical.
CSRF_EXEMPT_EXACT = {
    "/api/agent/enroll",        # one-time enrollment token in the JSON body
    "/api/agent/ingest",        # X-Agent-Token
    "/api/agent/job-result",    # X-Agent-Token
    "/api/agent/hostfw/report", # X-Agent-Token
    "/api/agent/telemetry",     # X-Agent-Token
    "/api/agent/service-restart/report", # X-Agent-Token
    "/api/agent/scripts/report",         # X-Agent-Token
    "/api/backups/report",      # X-Backup-Token
    "/api/fim/report",          # X-FIM-Token
    "/api/oncall/trigger",      # X-Page-Token
    "/api/snmp/ingest",         # X-Agent-Token
    "/api/topology/neighbors",  # X-Topo-Token
    "/api/v1/containers/checkin",  # X-Agent-Token (container/K8s DaemonSet & Sidecar agent)
    "/health", "/status",       # unauthenticated probes (read-only)
    "/oauth/token",             # OAuth2 client credentials: machine clients, no session/cookies; authenticated by client secret
    "/sso/saml/acs",            # SAML identity provider POST: signed assertion, bound to a single-use request started by the browser
}

def ensure_csrf(session: dict) -> str:
    tok = session.get(CSRF_SESSION_KEY)
    if not tok or not isinstance(tok, str) or len(tok) < 16:
        tok = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = tok
    return tok

def check_csrf(request: Request) -> bool:
    sess = request.session
    expected = sess.get(CSRF_SESSION_KEY)
    if not expected:
        return False
    got = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")
    if not got:
        # form body already consumed by FastAPI — use middleware that peeks before routing
        got = getattr(request.state, "csrf_form_token", None)
    if not got:
        return False
    return secrets.compare_digest(str(expected), str(got))

# ---- Idle session timeout (absolute lifetime, revocation and admin-network checks live in authguard) ----
LAST_SEEN_KEY = "_last_seen"

def touch_session(session: dict) -> None:
    session[LAST_SEEN_KEY] = time.time()

def session_idle_expired(session: dict) -> bool:
    last = session.get(LAST_SEEN_KEY)
    if last is None:
        return False  # first request after login will set it
    try:
        from . import authguard
        return (time.time() - float(last)) > authguard.idle_secs()
    except Exception:
        return False

# ---- Upload limits ----
MAX_UPLOAD_BYTES = int(os.environ.get("MMIT_MAX_UPLOAD_BYTES", str(32 * 1024 * 1024)))  # 32 MiB
ALLOWED_UPLOAD_EXT = {
    ".csv", ".txt", ".json", ".xml", ".zip", ".xlsx", ".xls", ".pdf",
    ".ckl", ".cklb", ".nessus", ".tar", ".gz", ".tgz", ".mmitbk", ".pem", ".crt", ".cer",
    ".key", ".csr", ".cfg", ".conf", ".config", ".leases", ".spdx", ".cdx",
}
EVIDENCE_UPLOAD_EXT = {
    ".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv", ".json", ".xml", ".zip",
    ".docx", ".xlsx", ".log", ".md",
}

def safe_filename(name: str | None, default: str = "upload") -> str:
    """Strip directory traversal, null bytes, and control characters from an uploaded filename."""
    s = (name or "").replace("\\", "/").split("/")[-1]
    s = re.sub(r"[\x00-\x1f\x7f]+", "", s).strip().lstrip(".")
    s = re.sub(r"[^A-Za-z0-9._ -]", "_", s)[:180].strip()
    return s or default

async def read_upload_limited(upload, *, max_bytes: int | None = None, allow_ext: set[str] | None = None) -> bytes:
    """Read UploadFile with bounded chunked size cap and optional extension allow-list. Does not change stored secrets."""
    state = _multipart_files.get()
    cap = max_bytes if max_bytes is not None else MAX_UPLOAD_BYTES
    if state is not None:
        cap = min(cap, max(0, state["limit"] - state["total"]))
    raw_name = (getattr(upload, "filename", None) or "")
    name = safe_filename(raw_name, "") if raw_name else ""
    if allow_ext is not None and raw_name:
        ext = Path(name).suffix.lower()
        if ext not in allow_ext:
            raise HTTPException(400, f"File type '{ext or '(none)'}' not allowed")
    chunks = []
    total = 0
    chunk_size = min(1024 * 1024, cap + 1)
    try:
        while True:
            part = await upload.read(chunk_size)
            if not part:
                break
            total += len(part)
            if total > cap:
                raise HTTPException(413, f"Upload exceeds {cap} bytes")
            chunks.append(part)
        raw = b"".join(chunks)
        if state is not None: state["total"] += len(raw)
        return raw
    except TypeError:
        # Test stubs whose async read() takes no size argument
        raw = await upload.read()
        if len(raw) > cap:
            raise HTTPException(413, f"Upload exceeds {cap} bytes")
        if state is not None: state["total"] += len(raw)
        return raw

_multipart_files = _upload_context.ContextVar("mmit_multipart_files", default=None)

async def read_body_limited(request: Request, *, max_bytes: int | None = None) -> bytes:
    """Read raw HTTP request body with a streaming byte cap; raises HTTP 413 before buffering oversized payloads."""
    cap = max_bytes if max_bytes is not None else MAX_UPLOAD_BYTES
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > cap:
                raise HTTPException(413, f"Request body exceeds {cap} bytes")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > cap:
            raise HTTPException(413, f"Request body exceeds {cap} bytes")
        chunks.append(chunk)
    data = b"".join(chunks)
    request._body = data
    return data

# ---- Safe path under a root (path traversal) ----
def safe_under(root: str | Path, name: str) -> Path:
    """Resolve name under root; raise 404 if escape attempted or missing."""
    root_p = Path(root).resolve()
    # reject absolute / null / parent
    if not name or name.startswith("/") or ".." in Path(name).parts or "\x00" in name:
        raise HTTPException(404)
    target = (root_p / name).resolve()
    try:
        target.relative_to(root_p)
    except ValueError:
        raise HTTPException(404)
    if not target.is_file():
        raise HTTPException(404)
    return target

# ---- Security headers, CSP nonce, session checks ----
import contextvars
_nonce_var: contextvars.ContextVar[str] = contextvars.ContextVar("csp_nonce", default="")

def csp_nonce() -> str:
    """Per-request nonce for inline <script>/<style> blocks (Jinja global; see templates)."""
    return _nonce_var.get()

PERMISSIONS_POLICY = ("accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), "
                      "magnetometer=(), microphone=(), midi=(), payment=(), usb=(), interest-cohort=()")

def build_csp(nonce: str) -> str:
    """Strict, offline-first policy: everything from this origin only. Inline <script>/<style> blocks need the per-request nonce;
    inline event-handler attributes, javascript: URLs (script-src-attr 'none'), and inline style attributes (style-src-attr 'none') are all blocked."""
    return "; ".join([
        "default-src 'self'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'", "object-src 'none'",
        "img-src 'self' data:", "connect-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'", "script-src-attr 'none'",
        f"style-src 'self' 'nonce-{nonce}'", "style-src-attr 'none'",
    ])

def _is_https(request: Request) -> bool:
    return request.url.scheme == "https"   # uvicorn --proxy-headers rewrites the scheme only for trusted proxies

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        nonce = secrets.token_urlsafe(16)
        tok = _nonce_var.set(nonce)
        try:
            response = await call_next(request)
        finally:
            _nonce_var.reset(tok)
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        h.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        h.setdefault("Content-Security-Policy", build_csp(nonce))
        path = request.url.path or "/"
        if not path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-store")   # signed-in pages and API answers must not sit in browser or proxy caches
            h.setdefault("Pragma", "no-cache")
        if _is_https(request):
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

def style_tag() -> str:
    """'<style nonce="...">' for HTML that Python builds itself (falls back to a bare tag outside a request, e.g. files written to disk)."""
    n = csp_nonce()
    return f'<style nonce="{n}">' if n else "<style>"

_DOC_PATHS = ("/docs", "/docs/oauth2-redirect", "/openapi.json", "/redoc")

def _html_403(msg: str) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><title>403</title><h1>403</h1><p>{msg}</p>", status_code=403)

class SessionIdleMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # SessionMiddleware must wrap outside; we run inside it
        try:
            sess = request.session
        except AssertionError:
            return await call_next(request)
        from . import authguard
        path = request.url.path or "/"
        if path in _DOC_PATHS and not authguard.docs_allowed(sess):
            return Response("Not Found", status_code=404)
        if path.startswith("/static/"):
            return await call_next(request)
        public = path.startswith("/login") or path.startswith("/setup/first-admin") or path in ("/health", "/status", "/about", "/legal")
        if sess.get("mfa_uid") and not authguard.mfa_pending_ok(sess):
            sess.pop("mfa_uid", None); sess.pop("mfa_ts", None)
        if sess.get("uid") and not public and authguard.session_problem(sess):
            from urllib.parse import quote
            from .p4 import sessions as _ss
            why = _ss.ended_message(sess.get(authguard.SID_KEY)); sess.clear()
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/login?msg=" + quote(why), 303)
        if not public and sess.get("uid") and session_idle_expired(sess):
            sess.clear()
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/login?msg=Session%20expired%20due%20to%20inactivity", 303)
        if sess.get("uid") and not public:   # B-27: an idle session is locked (password to continue) before it is signed out
            from .p4 import sessions as _ss
            locked = _ss.gate(request, sess, path)
            if locked is not None: return locked
        if sess.get("uid") and authguard.allowlist_nets():
            from .db import conn
            try:
                with conn() as c:
                    r = c.execute("SELECT platform_admin, groups FROM users WHERE id=?", (sess["uid"],)).fetchone()
            except Exception:
                r = None
            if r and not authguard.admin_ip_ok(request, {"platform_admin": r[0], "groups": r[1]}):
                authguard.log_event("ADMIN_IP_BLOCKED", request, str(sess.get("uid")), path=path)
                return _html_403("Administrator access is limited to approved networks.")
        if sess.get("uid") and not public and not sess.get("_locked"):
            touch_session(sess)
            from .p4 import sessions as _ss; _ss.touch(sess)
        return await call_next(request)

class SecureCookieMiddleware:
    """Outermost ASGI layer. Adds Secure to every cookie when the request arrived over HTTPS (directly or through a trusted proxy),
    so plain-HTTP lab installs still log in while TLS installs never leak a cookie over HTTP."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("scheme") != "https":
            return await self.app(scope, receive, send)
        async def send2(message):
            if message["type"] == "http.response.start":
                hdrs = []
                for k, v in message.get("headers") or []:
                    if k.lower() == b"set-cookie" and b"; secure" not in v.lower():
                        v = v + b"; Secure"
                    hdrs.append((k, v))
                message = {**message, "headers": hdrs}
            await send(message)
        await self.app(scope, receive, send2)

def _is_large_upload(path: str) -> bool:
    return path in (
        "/settings/backup/upload-restore",
        "/settings/backup/restore-preview",
        "/linux-scans/content/import",
        "/proposals/feed/import",
    ) or re.fullmatch(
        r"/(?:netpatch/plans/[0-9]+/fortigate/execute|capture/[0-9]+|tickets/[0-9]+/notes|findings/[0-9]+/evidence)",
        path,
    ) is not None


MULTIPART_OVERHEAD_BYTES = 1024 * 1024
PROXY_DEFAULT_BODY_BYTES = 50 * 1024 * 1024


def _multipart_limit() -> int:
    return int(os.environ.get("MMIT_MAX_MULTIPART_BYTES", str(128 * 1024 * 1024)))


def _limit_for(path: str, ctype: str) -> int:
    if path in ("/login", "/login/mfa", "/setup/first-admin", "/oauth/token"):
        return 64 * 1024
    if "multipart/form-data" in ctype:
        limit = _multipart_limit()
        # Allow multipart framing; the uploaded files themselves remain subject to their limits.
        return limit + MULTIPART_OVERHEAD_BYTES if _is_large_upload(path) else limit
    return int(os.environ.get("MMIT_MAX_BODY_BYTES", str(16 * 1024 * 1024)))

class RequestSizeMiddleware:
    """Refuses oversized request bodies before anything buffers them (Content-Length up front, byte count while streaming)."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)
        hdr = {k.lower(): v for k, v in scope.get("headers") or []}
        limit = _limit_for(scope.get("path", "/"), hdr.get(b"content-type", b"").decode("latin-1"))
        cl = hdr.get(b"content-length")
        if cl and cl.isdigit() and int(cl) > limit:
            await Response("Request body too large", status_code=413)(scope, receive, send)
            return
        seen = 0
        async def counted():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body") or b"")
                if seen > limit:
                    return {"type": "http.disconnect"}
            return msg
        if _is_large_upload(scope.get("path", "/")) and "multipart/form-data" in hdr.get(b"content-type", b"").decode("latin-1"):
            token = _multipart_files.set({"limit": _multipart_limit(), "total": 0})
            try:
                await self.app(scope, counted, send)
            finally:
                _multipart_files.reset(token)
            return
        await self.app(scope, counted, send)


_REDIR_EXEMPT = ("/sso/", "/scim/", "/auth/oidc/")   # these hand the browser to the configured identity provider on purpose

def _is_external_location(loc: str, host: str) -> bool:
    l = loc.strip()
    if l.startswith(("//", "\\", "/\\")):
        return True                                   # protocol-relative: https://evil.example through the current scheme
    if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", l):
        if l.lower().startswith(("http://", "https://")):
            return l.split("/", 3)[2].split("@")[-1].lower() != host.lower()
        return True                                   # javascript:, data:, and the like
    return False

class RedirectGuardMiddleware:
    """Last line of defence against open redirects. Many forms carry a 'back' field; a forged one must never send a signed-in user to another site.
    Any redirect that points off this host is replaced with '/', except the identity-provider hand-offs under /sso/."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "/")
        host = dict((k.lower(), v) for k, v in scope.get("headers") or []).get(b"host", b"").decode("latin-1")
        async def send2(message):
            if message["type"] == "http.response.start":
                hdrs = []
                for k, v in message.get("headers") or []:
                    if (k.lower() == b"location" and message.get("status") in (301, 302, 303, 307, 308) and not path.startswith(_REDIR_EXEMPT)
                            and _is_external_location(v.decode("latin-1"), host)):
                        log.warning("blocked off-site redirect from %s", path)
                        v = b"/"
                    hdrs.append((k, v))
                have = {k.lower() for k, _ in hdrs}
                # answers produced before the header layer (CSRF refusals, size limits, redirects) still get the baseline headers
                for k, v in ((b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
                             (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"), (b"referrer-policy", b"same-origin"), (b"cache-control", b"no-store")):
                    if k not in have and not (k == b"cache-control" and path.startswith("/static/")):
                        hdrs.append((k, v))
                message = {**message, "headers": hdrs}
            await send(message)
        await self.app(scope, receive, send2)

def _attach_csrf_cookie(response: Response, tok: str) -> Response:
    """Readable cookie so browser JS / e2e clients can send X-CSRF-Token (double-submit with session)."""
    if hasattr(response, "set_cookie"):
        response.set_cookie("csrf_token", tok, httponly=False, samesite="lax", path="/", max_age=72 * 3600)
    return response

def _csrf_cookie_send(send, tok: str):
    """Wrap ASGI send to attach the readable csrf_token cookie (same as _attach_csrf_cookie)."""
    async def send_wrapper(message):
        if message["type"] == "http.response.start":
            r = Response()
            _attach_csrf_cookie(r, tok)
            headers = list(message.get("headers") or [])
            headers.extend((k, v) for k, v in r.raw_headers if k.lower() == b"set-cookie")
            message = {**message, "headers": headers}
        await send(message)
    return send_wrapper

def _replay_receive(body: bytes):
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}
    return receive

async def _reject_csrf(scope, send, tok: str, accept: str):
    if "application/json" in (accept or ""):
        resp = JSONResponse({"detail": "CSRF validation failed"}, status_code=403)
    else:
        resp = HTMLResponse("<h1>403</h1><p>CSRF validation failed. Reload the page and try again.</p>", status_code=403)
    _attach_csrf_cookie(resp, tok)
    await resp(scope, _replay_receive(b""), send)

class CSRFMiddleware:
    """Pure ASGI CSRF check. Must not use BaseHTTPMiddleware.

    BaseHTTPMiddleware builds a new Request for call_next and does not replay a
    body already read via request.form()/body(). Browser form POSTs send
    csrf_token in the body (no X-CSRF-Token header), so the old middleware
    consumed the stream and FastAPI Form(...) saw an empty body → 422
    missing username/password on /login (and any other form route).
    E2E clients that inject X-CSRF-Token never hit this path.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        path = request.url.path or "/"
        try:
            sess = request.session
        except AssertionError:
            await self.app(scope, receive, send)
            return
        tok = ensure_csrf(sess)
        cookie_send = _csrf_cookie_send(send, tok)
        if request.method in SAFE_METHODS:
            await self.app(scope, receive, cookie_send)
            return
        if _is_large_upload(scope.get("path", path)):
            cl = request.headers.get("content-length", "")
            large = "transfer-encoding" in request.headers or (cl.isdigit() and int(cl) > PROXY_DEFAULT_BODY_BYTES)
            if large:
                from .db import q
                uid = sess.get("uid")
                account = q("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None
                if (not account or account.get("active", 1) == 0
                        or int(account.get("sess_epoch") or 0) != int(sess.get("ep") or 0)):
                    await JSONResponse({"detail": "Sign in to upload files"}, status_code=401, headers={"Connection": "close"})(scope, receive, cookie_send)
                    return
        if path in CSRF_EXEMPT_EXACT or any(path.startswith(p) for p in CSRF_EXEMPT_PREFIXES):
            await self.app(scope, receive, cookie_send)
            return
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            await self.app(scope, receive, cookie_send)
            return
        ctype = request.headers.get("content-type", "")
        token = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")
        inner_receive = receive
        if not token and ("application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype):
            cap = MAX_UPLOAD_BYTES + 1024 * 1024
            if "multipart/form-data" in ctype and sess.get("uid") and _is_large_upload(path):
                cap = max(cap, _limit_for(path, ctype))
            try:
                body = await read_body_limited(request, max_bytes=cap)
            except HTTPException as exc:
                await JSONResponse({"detail": exc.detail}, status_code=exc.status_code)(scope, receive, cookie_send)
                return
            inner_receive = _replay_receive(body)
            # Parse from the cached body on this Request, then close upload spools.
            form = await request.form()
            try:
                token = form.get("csrf_token") or form.get("_csrf")
            finally:
                close = getattr(form, "close", None)
                if close:
                    await close()
            request.state.csrf_form_token = token
        # Cookie alone is NOT accepted (would be sent cross-site). Require form field or X-CSRF-Token header.
        expected = sess.get(CSRF_SESSION_KEY)
        if not expected or not token or not secrets.compare_digest(str(expected), str(token)):
            log.info("CSRF rejected %s %s", request.method, path)
            await _reject_csrf(scope, send, tok, request.headers.get("accept", ""))
            return
        await self.app(scope, inner_receive, cookie_send)

# Record the connecting socket before uvicorn applies forwarded headers. Certificate sign-in
# checks this address so that MMIT_TRUSTED_PROXY_CIDRS refers to the reverse proxy itself.
def _preserve_original_client():
    try:
        from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
    except ImportError:
        return
    original_call = ProxyHeadersMiddleware.__call__
    if getattr(original_call, "_mmit_preserves_client", False):
        return

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope["mmit.original_client"] = scope.get("client")
        await original_call(self, scope, receive, send)

    __call__._mmit_preserves_client = True
    ProxyHeadersMiddleware.__call__ = __call__


_preserve_original_client()
