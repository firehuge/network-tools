"""Session controls (B-27): concurrent-session limit (global and per role class, evict or reject), per-role idle lock and absolute timeouts, last sign-in display, and an idle lock that is not a logout.

Server-side session registry (user_sessions) sits beside the signed cookie. The cookie still carries identity (authguard / sessionsign are untouched); the registry adds
what a cookie cannot know: how many sessions an account has, where from, which role class it belongs to, and which sessions are locked. Limits are enforced when a session
is created by ending the oldest ones (default, policy=evict) or rejecting the new sign-in (policy=reject), always logging an audit event.

Settings (settings table, also written live by a compliance profile):
  session_concurrent_max (0 = unlimited), session_limit_admin / _tenant_admin / _user (0 = use global),
  session_limit_policy ("evict" or "reject"),
  session_lock_minutes (0 = no lock) + session_lock_minutes_admin / _tenant_admin / _user (0 = use global),
  session_abs_minutes_admin / _tenant_admin / _user (0 = use global sec_session_absolute_hours)."""
from __future__ import annotations
import time, secrets, datetime as dt
from urllib.parse import quote
from typing import Optional
from fastapi import APIRouter, Request, Depends, Form, HTTPException
from pydantic import BaseModel
from fastapi.responses import RedirectResponse, JSONResponse
from ..db import ex, q, conn
from .. import authguard as ag

router = APIRouter()
KEYS = {
    "session_concurrent_max": ("Concurrent sessions per account (0 = unlimited)", 0, 20),
    "session_limit_admin": ("Concurrent limit for platform administrators (0 = use global)", 0, 20),
    "session_limit_tenant_admin": ("Concurrent limit for tenant administrators (0 = use global)", 0, 20),
    "session_limit_user": ("Concurrent limit for everyone else (0 = use global)", 0, 20),
    "session_lock_minutes": ("Lock the screen after idle minutes (0 = never lock)", 0, 1440),
    "session_lock_minutes_admin": ("Idle lock minutes for platform administrators (0 = use global)", 0, 1440),
    "session_lock_minutes_tenant_admin": ("Idle lock minutes for tenant administrators (0 = use global)", 0, 1440),
    "session_lock_minutes_user": ("Idle lock minutes for everyone else (0 = use global)", 0, 1440),
    "session_abs_minutes_admin": ("Absolute session timeout in minutes for platform administrators (0 = use global)", 0, 4320),
    "session_abs_minutes_tenant_admin": ("Absolute session timeout in minutes for tenant administrators (0 = use global)", 0, 4320),
    "session_abs_minutes_user": ("Absolute session timeout in minutes for everyone else (0 = use global)", 0, 4320),
}
POLICY_KEY = "session_limit_policy"
POLICY_VALUES = ("evict", "reject")
LOCK_OK = ("/lock", "/lock/unlock", "/lock/now", "/session/lock", "/session/lock/now", "/logout", "/theme")

class SessionPolicyUpdateIn(BaseModel):
    session_limit_policy: Optional[str] = None
    session_concurrent_max: Optional[int] = None
    session_limit_admin: Optional[int] = None
    session_limit_tenant_admin: Optional[int] = None
    session_limit_user: Optional[int] = None
    session_lock_minutes: Optional[int] = None
    session_lock_minutes_admin: Optional[int] = None
    session_lock_minutes_tenant_admin: Optional[int] = None
    session_lock_minutes_user: Optional[int] = None
    session_abs_minutes_admin: Optional[int] = None
    session_abs_minutes_tenant_admin: Optional[int] = None
    session_abs_minutes_user: Optional[int] = None

COLS_SESSION_POLICY = [
    ("session_limit_policy", "Action when concurrent-session limit is reached: evict or reject"),
    ("session_concurrent_max", "Global concurrent sessions per account (0 = unlimited)"),
    ("session_limit_admin", "Concurrent limit for platform administrators (0 = inherit global)"),
    ("session_limit_tenant_admin", "Concurrent limit for tenant administrators (0 = inherit global)"),
    ("session_limit_user", "Concurrent limit for standard users (0 = inherit global)"),
    ("session_lock_minutes", "Global idle lock timeout in minutes (0 = disabled)"),
    ("session_lock_minutes_admin", "Idle lock timeout in minutes for platform administrators (0 = inherit global)"),
    ("session_lock_minutes_tenant_admin", "Idle lock timeout in minutes for tenant administrators (0 = inherit global)"),
    ("session_lock_minutes_user", "Idle lock timeout in minutes for standard users (0 = inherit global)"),
    ("session_abs_minutes_admin", "Absolute session timeout in minutes for platform administrators (0 = inherit global)"),
    ("session_abs_minutes_tenant_admin", "Absolute session timeout in minutes for tenant administrators (0 = inherit global)"),
    ("session_abs_minutes_user", "Absolute session timeout in minutes for standard users (0 = inherit global)"),
    ("global_idle_minutes", "Global idle sign-out timeout in minutes"),
    ("global_absolute_hours", "Global absolute session timeout in hours"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS user_sessions(sid TEXT PRIMARY KEY, ref TEXT, uid INTEGER NOT NULL, role TEXT DEFAULT 'user', created REAL, last_seen REAL, locked_at REAL, ip TEXT, ua TEXT, epoch INTEGER DEFAULT 0,
  state TEXT DEFAULT 'active', ended REAL, reason TEXT);
CREATE INDEX IF NOT EXISTS ix_user_sessions_uid ON user_sessions(uid, state);
"""

def migrate():
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        for col, decl in (("prev_login", "TEXT"), ("prev_login_ip", "TEXT"), ("last_login_ip", "TEXT"), ("prev_login_fails", "INTEGER DEFAULT 0")):
            if col not in cols:
                c.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")
        scols = {r[1] for r in c.execute("PRAGMA table_info(user_sessions)")}
        if scols:
            for col, decl in (("locked_at", "REAL"), ("role", "TEXT DEFAULT 'user'")):
                if col not in scols:
                    c.execute(f"ALTER TABLE user_sessions ADD COLUMN {col} {decl}")

# ------------------------------------------------------------------ settings
_C = {"t": 0.0, "v": {}}
def cfg():
    if time.time() - _C["t"] > 5:
        v = {r["k"]: r["v"] for r in q("SELECT k, v FROM settings WHERE k LIKE 'session\\_%' ESCAPE '\\'")}
        _C.update(t=time.time(), v=v)
    return _C["v"]

def get(key):
    if key == POLICY_KEY:
        val = (cfg().get(POLICY_KEY) or "evict").strip().lower()
        return val if val in POLICY_VALUES else "evict"
    try:
        return max(0, int(float(cfg().get(key) or 0)))
    except ValueError:
        return 0

def limit_policy() -> str:
    return get(POLICY_KEY)

def live(key):
    return get(key)

def write(key, value):
    if key == POLICY_KEY:
        val = str(value).strip().lower()
        if val not in POLICY_VALUES:
            raise ValueError("session_limit_policy must be evict or reject")
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, val))
    else:
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(int(value))))
    _C["t"] = 0.0

def row_warn(key, cur, new):
    if key == POLICY_KEY and new == "reject" and cur != "reject":
        return "reject mode blocks new sign-ins once an account reaches its concurrent-session limit until an existing session ends"
    if key.startswith("session_limit_") or key == "session_concurrent_max":
        return "lower than now: accounts above the limit lose their oldest sessions at their next sign-in" if (new and (not cur or new < cur)) else ""
    if key.startswith("session_lock_minutes") and new and (not cur or new < cur):
        return "sessions idle longer than this are locked and ask for the password at their next request (nobody is signed out by the change)"
    if key.startswith("session_abs_minutes") and new and (not cur or new < cur):
        return "sessions older than this absolute limit are signed out at their next request"
    return ""

def role_class(u):
    if u.get("platform_admin"):
        return "admin"
    if q("SELECT 1 FROM org_members WHERE username=? AND role='tenant_admin' LIMIT 1", (u.get("username"),), one=True):
        return "tenant_admin"
    return "user"

def limit_for(u):
    own = get("session_limit_" + role_class(u))
    return own or get("session_concurrent_max")

def lock_minutes_for(u) -> int:
    own = get("session_lock_minutes_" + role_class(u)) if u else 0
    return own or get("session_lock_minutes")

def absolute_secs_for(u) -> int:
    own = get("session_abs_minutes_" + role_class(u)) if u else 0
    return (own * 60) if own else ag.absolute_secs()

# ------------------------------------------------------------------ registry
def _ip(request):
    try:
        return ag.client_ip(request)
    except Exception:
        return ""

def active_rows(uid=None):
    n = time.time()
    max_abs = max(ag.absolute_secs(), 72 * 3600)
    if uid:
        rows = q(
            "SELECT s.*, u.username, u.platform_admin, u.groups FROM user_sessions s JOIN users u ON u.id=s.uid "
            "WHERE s.state!='ended' AND s.created>? AND s.last_seen>? AND s.epoch=COALESCE(u.sess_epoch,0) AND s.uid=? ORDER BY s.created",
            (n - max_abs, n - ag.idle_secs(), uid),
        )
    else:
        rows = q(
            "SELECT s.*, u.username, u.platform_admin, u.groups FROM user_sessions s JOIN users u ON u.id=s.uid "
            "WHERE s.state!='ended' AND s.created>? AND s.last_seen>? AND s.epoch=COALESCE(u.sess_epoch,0) ORDER BY s.created",
            (n - max_abs, n - ag.idle_secs()),
        )
    out = []
    for r in rows:
        abs_s = absolute_secs_for(r)
        if n - float(r.get("created") or 0) <= abs_s:
            out.append(r)
    return out

def would_reject(uid, u) -> tuple[bool, int]:
    """Return (True, limit) when policy is reject and this user is already at or above their concurrent-session limit."""
    if limit_policy() != "reject":
        return False, 0
    lim = limit_for(u)
    if not lim:
        return False, 0
    rows = active_rows(uid)
    return (len(rows) >= lim, lim)

def end(sid, reason, created=None):
    n = time.time()
    ex("UPDATE user_sessions SET state='ended', ended=?, reason=? WHERE sid=?", (n, reason, sid))
    ex("INSERT OR REPLACE INTO revoked_session(sid, exp) VALUES(?,?)", (sid, float(created or n) + ag.absolute_secs() + 60))

def register(request, uid, u):
    """Record this sign-in and enforce the concurrent-session limit (oldest sessions end first in evict mode)."""
    from ..main import audit
    s = request.session; n = time.time()
    if not s.get(ag.SID_KEY):
        s[ag.SID_KEY] = secrets.token_urlsafe(16)
    if s.get(ag.LOGIN_TS_KEY) is None:
        s[ag.LOGIN_TS_KEY] = n
    ex("DELETE FROM user_sessions WHERE created<?", (n - ag.absolute_secs() - 86400,))
    lim = limit_for(u)
    if lim and limit_policy() == "evict":
        rows = active_rows(uid)
        while len(rows) >= lim:
            old = rows.pop(0); end(old["sid"], "limit", old["created"])
            audit(u, f"session ended: concurrent-session limit ({lim}) reached for {u['username']}; oldest session (from {old.get('ip') or '?'}) signed out")
    ex("INSERT OR REPLACE INTO user_sessions(sid,ref,uid,role,created,last_seen,locked_at,ip,ua,epoch,state) VALUES(?,?,?,?,?,?,NULL,?,?,?,'active')",
       (s[ag.SID_KEY], secrets.token_hex(6), uid, role_class(u), float(s[ag.LOGIN_TS_KEY]), n, _ip(request), (request.headers.get("user-agent") or "")[:200], int(u.get("sess_epoch") or 0)))

def on_sign_in(request, uid):
    """Called by main.bind_session for every sign-in path: last sign-in capture, then the registry."""
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u:
        return
    prev, pip = u.get("last_login"), u.get("last_login_ip")
    fails = 0
    if prev:
        try:
            since = dt.datetime.fromisoformat(str(prev)[:19]).timestamp()
        except ValueError:
            since = 0
        fails = (q("SELECT COUNT(*) n FROM auth_event WHERE kind IN ('LOGIN_FAIL','MFA_FAIL') AND LOWER(username)=? AND ts>?", (u["username"].lower(), since), one=True) or {}).get("n", 0)
        request.session["_prev"] = {"ts": str(prev)[:19], "ip": pip or "", "fails": fails}
    ex("UPDATE users SET prev_login=?, prev_login_ip=?, prev_login_fails=?, last_login_ip=? WHERE id=?", (prev, pip, int(fails), _ip(request), uid))
    register(request, uid, u)

def touch(sess):
    sid, n = sess.get(ag.SID_KEY), time.time()
    if not sid or n - float(sess.get("_reg_t") or 0) < 30:
        return
    sess["_reg_t"] = n
    ex("UPDATE user_sessions SET last_seen=? WHERE sid=? AND state!='ended'", (n, sid))

def ended_message(sid):
    r = q("SELECT reason FROM user_sessions WHERE sid=?", (sid,), one=True) if sid else None
    return {"limit": "Signed out: this account signed in somewhere else and reached its session limit", "admin": "Signed out: an administrator ended this session",
            "user": "Signed out: this session was ended from another session", "logout": "Please sign in again"}.get((r or {}).get("reason"), "Please sign in again")

def mark_logout(sid):
    if sid:
        ex("UPDATE user_sessions SET state='ended', ended=?, reason='logout' WHERE sid=?", (time.time(), sid))

# ------------------------------------------------------------------ idle lock
def lock(sess, why="idle"):
    n = time.time()
    sess["_locked"] = 1; sid = sess.get(ag.SID_KEY)
    if sid:
        ex("UPDATE user_sessions SET state='locked', locked_at=? WHERE sid=? AND state='active'", (n, sid))
    u = q("SELECT username FROM users WHERE id=?", (sess.get("uid"),), one=True)
    if u:
        from ..main import audit; audit(u, f"session locked ({why}); the session stays signed in and asks for the password again")

def gate(request, sess, path):
    """None to carry on, or a response when this session is locked. Called by the session middleware for signed-in, non-public requests."""
    from ..security import LAST_SEEN_KEY
    u = q("SELECT id, username, platform_admin, groups FROM users WHERE id=?", (sess.get("uid"),), one=True) if sess.get("uid") else None
    ls = (lock_minutes_for(u) if u else get("session_lock_minutes")) * 60
    last = sess.get(LAST_SEEN_KEY)
    if not sess.get("_locked") and ls and last is not None and time.time() - float(last) > ls:
        lock(sess)
    if not sess.get("_locked") or path in LOCK_OK or path.startswith("/static/"):
        return None
    if request.method == "GET" and not path.startswith("/api/"):
        return RedirectResponse("/lock?next=" + quote(path + ("?" + request.url.query if request.url.query else ""), safe="/?=&"), 303)
    return JSONResponse({"detail": "Session locked: enter your password to continue"}, status_code=423)

def _next(n):
    return n if n.startswith("/") and not n.startswith("//") and "\\" not in n else "/"

def _lock_page(request, error="", nxt="/", status=200):
    from ..main import T, _login_ctx
    from . import mfa
    u = q("SELECT * FROM users WHERE id=?", (request.session.get("uid"),), one=True) or {}
    ctx = _login_ctx(request, error); ctx.update(name=u.get("name") or u.get("username", ""), username=u.get("username", ""), next=nxt, local=(u.get("source") or "local") == "local", totp=mfa.user_has_totp(u))
    return T.TemplateResponse(request, "lock.html", ctx, status_code=status)

@router.get("/lock")
@router.get("/session/lock")
def lock_page(request: Request, next: str = "/"):
    s = request.session
    if not s.get("uid"):
        return RedirectResponse("/login", 303)
    if not s.get("_locked"):
        return RedirectResponse(_next(next), 303)
    return _lock_page(request, nxt=_next(next))

@router.post("/lock/now")
@router.post("/session/lock/now")
def lock_now(request: Request):
    if not request.session.get("uid"):
        return RedirectResponse("/login", 303)
    lock(request.session, "locked by the user"); return RedirectResponse("/lock", 303)

@router.post("/lock/unlock")
@router.post("/session/lock")
def unlock(request: Request, password: str = Form(""), code: str = Form(""), next: str = Form("/")):
    from ..main import audit
    from . import mfa
    s = request.session; uid = s.get("uid"); nxt = _next(next)
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None
    if not u:
        return RedirectResponse("/login", 303)
    if not s.get("_locked"):
        return RedirectResponse(nxt, 303)
    if ag.blocked_seconds(request, u["username"]):
        return _lock_page(request, "Too many failed attempts. Try again later.", nxt, 429)
    ok = (u.get("source") or "local") == "local" and ag.verify_password(u, password)
    if ok and mfa.user_has_totp(u):
        ok = mfa.verify_totp_once(u, code)
    if not ok:
        ag.register_failure(request, u["username"], "unlock_bad_credentials"); audit(u, "session unlock failed")
        return _lock_page(request, "Wrong password" + (" or code" if mfa.user_has_totp(u) else ""), nxt, 401)
    ag.register_success(request, u["username"])
    from ..security import touch_session
    s.pop("_locked", None); touch_session(s)
    ex("UPDATE user_sessions SET state='active', locked_at=NULL, last_seen=? WHERE sid=? AND state='locked'", (time.time(), s.get(ag.SID_KEY)))
    audit(u, "session unlocked")
    return RedirectResponse(nxt, 303)

# ------------------------------------------------------------------ pages & API
from ..main import user, render, audit
from . import tenancy as _ten
_ten.SCOPES.setdefault("admin:write", "Update authentication and session security policy settings")

def _fmt(ts):
    return dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")

def _go(path, msg=""):
    return RedirectResponse(path + (f"?msg={quote(msg)}" if msg else ""), 303)

def _view(rows, mine_sid=None):
    return [dict(ref=r["ref"], user=r["username"], role=r.get("role") or role_class(r), since=_fmt(r["created"]), seen=_fmt(r["last_seen"]),
                 ip=r.get("ip") or "", ua=(r.get("ua") or "")[:60], state=r["state"], current=(r["sid"] == mine_sid)) for r in rows]

def policy_summary() -> dict:
    out = {POLICY_KEY: limit_policy()}
    for k in KEYS:
        out[k] = get(k)
    out["global_idle_minutes"] = ag.idle_secs() // 60
    out["global_absolute_hours"] = ag.absolute_secs() // 3600
    return out

def _session_admin(request: Request) -> dict | None:
    if request.headers.get("authorization", "").lower().startswith("bearer "):
        return None
    uid = request.session.get("uid") if hasattr(request, "session") else None
    if uid:
        u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
        if u and u.get("active", 1) != 0 and u.get("platform_admin"):
            return {"user": u}
        raise HTTPException(403, "Platform administrator required")
    return None

@router.get("/api/v1/auth/sessions/policy")
def api_get_policy(request: Request):
    _session_admin(request) or _ten.api_auth(request, "admin:read")
    return policy_summary()

@router.put("/api/v1/auth/sessions/policy")
async def api_put_policy(request: Request):
    ctx = _session_admin(request) or _ten.api_auth(request, "admin:write")
    from . import profiles as P
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "JSON object expected")
    reg = P.registry()
    changed = []
    for k, raw in body.items():
        if k == POLICY_KEY:
            val = str(raw).strip().lower()
            if val not in POLICY_VALUES:
                raise HTTPException(400, f"{k}: must be one of {', '.join(POLICY_VALUES)}")
            if val != limit_policy():
                write(k, val); P.note_change(k); changed.append(f"{k}={val}")
        elif k in KEYS:
            try:
                val = int(raw)
            except (TypeError, ValueError):
                raise HTTPException(400, f"{k}: must be a whole number")
            why = P.check_value(reg[k], val)
            if why:
                raise HTTPException(400, f"{k}: {why}")
            if val != get(k):
                write(k, val); P.note_change(k); changed.append(f"{k}={val}")
        else:
            raise HTTPException(400, f"Unknown setting: {k}")
    actor = {"username": (ctx.get("user") or {}).get("username") or ctx.get("label") or "api"}
    audit(actor, "session controls updated via API: " + (", ".join(changed) or "no change"))
    return policy_summary()

@router.get("/me/sessions")
def mine(request: Request, msg: str = "", u=Depends(user)):
    prev = {"ts": u.get("prev_login") or "", "ip": u.get("prev_login_ip") or "", "fails": int(u.get("prev_login_fails") or 0)}
    return render(request, "sessions.html", u, admin=False, msg=msg, rows=_view(active_rows(u["id"]), request.session.get(ag.SID_KEY)),
                  prev=prev, cur={"ts": u.get("last_login") or "", "ip": u.get("last_login_ip") or ""})

@router.post("/me/sessions/end")
def end_mine(request: Request, u=Depends(user), ref: str = Form("")):
    r = q("SELECT * FROM user_sessions WHERE ref=? AND uid=? AND state!='ended'", (ref, u["id"]), one=True)
    if not r or r["sid"] == request.session.get(ag.SID_KEY):
        return _go("/me/sessions", "Pick another session (use Sign out for this one)")
    end(r["sid"], "user", r["created"]); audit(u, f"session ended by its owner (from {r.get('ip') or '?'})"); return _go("/me/sessions", "Session ended")

@router.post("/me/sessions/end-others")
def end_others(request: Request, u=Depends(user)):
    me = request.session.get(ag.SID_KEY); n = 0
    for r in active_rows(u["id"]):
        if r["sid"] != me:
            end(r["sid"], "user", r["created"]); n += 1
    audit(u, f"sessions ended by their owner: {n} other session(s)"); return _go("/me/sessions", f"{n} other session(s) ended")

@router.get("/settings/sessions")
def admin_page(request: Request, msg: str = "", u=Depends(user)):
    _ten.require_platform(u)
    from . import profiles as P
    return render(request, "sessions.html", u, admin=True, msg=msg, rows=_view(active_rows(), request.session.get(ag.SID_KEY)), prev=None, cur=None,
                  fields=[(k, lab, lo, hi, get(k), P.governed(k)) for k, (lab, lo, hi) in KEYS.items()],
                  limit_policy=limit_policy(), policy_gov=P.governed(POLICY_KEY), idle=ag.idle_secs() // 60, abs_hours=ag.absolute_secs() // 3600)

@router.post("/settings/sessions")
def admin_save(request: Request, u=Depends(user),
               session_limit_policy: str = Form("evict"),
               session_concurrent_max: str = Form("0"),
               session_limit_admin: str = Form("0"),
               session_limit_tenant_admin: str = Form("0"),
               session_limit_user: str = Form("0"),
               session_lock_minutes: str = Form("0"),
               session_lock_minutes_admin: str = Form("0"),
               session_lock_minutes_tenant_admin: str = Form("0"),
               session_lock_minutes_user: str = Form("0"),
               session_abs_minutes_admin: str = Form("0"),
               session_abs_minutes_tenant_admin: str = Form("0"),
               session_abs_minutes_user: str = Form("0")):
    _ten.require_platform(u)
    from . import profiles as P
    pol_val = (session_limit_policy or "evict").strip().lower()
    if pol_val not in POLICY_VALUES:
        return _go("/settings/sessions", "Concurrent session policy must be evict or reject")
    form = dict(
        session_concurrent_max=session_concurrent_max,
        session_limit_admin=session_limit_admin,
        session_limit_tenant_admin=session_limit_tenant_admin,
        session_limit_user=session_limit_user,
        session_lock_minutes=session_lock_minutes,
        session_lock_minutes_admin=session_lock_minutes_admin,
        session_lock_minutes_tenant_admin=session_lock_minutes_tenant_admin,
        session_lock_minutes_user=session_lock_minutes_user,
        session_abs_minutes_admin=session_abs_minutes_admin,
        session_abs_minutes_tenant_admin=session_abs_minutes_tenant_admin,
        session_abs_minutes_user=session_abs_minutes_user,
    )
    new = {}
    for k, (lab, lo, hi) in KEYS.items():
        try:
            v = int(form[k].strip())
        except ValueError:
            return _go("/settings/sessions", f"{lab}: must be a whole number")
        why = P.check_value(P.registry()[k], v)
        if why:
            return _go("/settings/sessions", f"{lab}: {why}")
        new[k] = v
    ch = [k for k, v in new.items() if v != get(k)]
    for k in ch:
        write(k, new[k]); P.note_change(k)
    pol_changed = pol_val != limit_policy()
    if pol_changed:
        write(POLICY_KEY, pol_val); P.note_change(POLICY_KEY)
    parts = [f"{k}={new[k]}" for k in ch] + ([f"{POLICY_KEY}={pol_val}"] if pol_changed else [])
    audit(u, "session controls saved: " + (", ".join(parts) or "no change"))
    return _go("/settings/sessions", "Saved. Limits apply at the next sign-in; timeouts apply to active sessions at their next request.")

@router.post("/settings/sessions/end")
def admin_end(request: Request, u=Depends(user), ref: str = Form("")):
    _ten.require_platform(u)
    r = q("SELECT s.*, x.username FROM user_sessions s JOIN users x ON x.id=s.uid WHERE s.ref=? AND s.state!='ended'", (ref,), one=True)
    if not r:
        return _go("/settings/sessions", "No such session")
    end(r["sid"], "admin", r["created"]); audit(u, f"session ended by an administrator: {r['username']} (from {r.get('ip') or '?'})")
    return _go("/settings/sessions", "Session ended")


# ── Pillar 106: Active User Session Lifetime & Revocation Hygiene Auditor ─────

def audit_user_session_hygiene(*, top_n: int = 25) -> dict:
    """Audit user_sessions for long-lived (>24h) active sessions, stale idle (>12h) active sessions, and high concurrent sessions per user."""
    from datetime import datetime, timezone
    import time as _time
    now_iso = datetime.now(timezone.utc).isoformat()
    now_ep = _time.time()
    try:
        active = [dict(r) for r in q("SELECT sid, ref, uid, role, created, last_seen, ip, state FROM user_sessions WHERE lower(COALESCE(state,''))='active' ORDER BY created ASC LIMIT 1000")]
    except Exception:
        active = []
    long_lived = [x for x in active if x.get("created") and (now_ep - float(x["created"])) > 86400]
    stale_idle = [x for x in active if x.get("last_seen") and (now_ep - float(x["last_seen"])) > 43200]
    per_uid = {}
    for x in active:
        per_uid[x.get("uid")] = per_uid.get(x.get("uid"), 0) + 1
    excessive_users = [uid for uid, cnt in per_uid.items() if cnt > 5]
    findings = []
    for x in long_lived[:top_n]:
        findings.append({
            "severity": "high",
            "category": "long_lived_active_session",
            "session_ref": x.get("ref") or x.get("sid"),
            "detail": f"Active session for uid={x.get('uid')} ({x.get('role')}) has exceeded 24h maximum lifetime.",
        })
    for x in stale_idle[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "stale_idle_active_session",
            "session_ref": x.get("ref") or x.get("sid"),
            "detail": f"Active session for uid={x.get('uid')} has been idle for >12 hours without revocation.",
        })
    for uid in excessive_users[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "excessive_concurrent_sessions",
            "user_id": uid,
            "detail": f"User #{uid} holds {per_uid[uid]} concurrent active sessions (>5 threshold).",
        })
    score = 100
    score -= min(40, len(long_lived) * 15)
    score -= min(35, len(stale_idle) * 10)
    score -= min(25, len(excessive_users) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.user_session_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "active_sessions": len(active),
            "long_lived_sessions": len(long_lived),
            "stale_idle_sessions": len(stale_idle),
            "excessive_concurrent_users": len(excessive_users),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/user-session-hygiene-audit")
def api_user_session_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_user_session_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Active User Session Lifetime & Revocation Hygiene ({data['grade']} / {data['score']})",
            f"- Active Sessions: {sm['active_sessions']} | Long-Lived (>24h): {sm['long_lived_sessions']} | Stale Idle (>12h): {sm['stale_idle_sessions']} | Excessive Concurrent Users: {sm['excessive_concurrent_users']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
