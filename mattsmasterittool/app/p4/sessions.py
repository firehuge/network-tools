"""Session controls (B-27): concurrent-session limit (global and per role class), last sign-in display, and an idle lock that is not a logout.

Server-side session registry (user_sessions) sits beside the signed cookie. The cookie still carries identity (authguard / sessionsign are untouched); the registry only
adds what a cookie cannot know: how many sessions an account has, where from, and which are locked. Limits are enforced when a session is created by ending the
oldest ones (revoked_session, the same revocation a logout uses), so a forgotten browser can never lock the owner out.

Settings (settings table, also written live by a compliance profile): session_concurrent_max (0 = unlimited), session_limit_admin / _tenant_admin / _user (0 = use the
global value; a non-zero value replaces it for that role class), session_lock_minutes (0 = no lock; the lock engages after this many idle minutes and asks for the
password again; the sign-out after sec_session_idle_minutes still applies). Role class: platform administrator, tenant administrator, everyone else."""
from __future__ import annotations
import time, secrets, datetime as dt
from urllib.parse import quote
from fastapi import APIRouter, Request, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse
from ..db import ex, q, conn
from .. import authguard as ag

router = APIRouter()
KEYS = {"session_concurrent_max": ("Concurrent sessions per account (0 = unlimited)", 0, 20), "session_limit_admin": ("Limit for platform administrators (0 = use the value above)", 0, 20),
        "session_limit_tenant_admin": ("Limit for tenant administrators (0 = use the value above)", 0, 20), "session_limit_user": ("Limit for everyone else (0 = use the value above)", 0, 20),
        "session_lock_minutes": ("Lock the screen after idle minutes (0 = never lock)", 0, 1440)}
LOCK_OK = ("/lock", "/lock/unlock", "/lock/now", "/logout", "/theme")

SCHEMA = """
CREATE TABLE IF NOT EXISTS user_sessions(sid TEXT PRIMARY KEY, ref TEXT, uid INTEGER NOT NULL, created REAL, last_seen REAL, ip TEXT, ua TEXT, epoch INTEGER DEFAULT 0,
  state TEXT DEFAULT 'active', ended REAL, reason TEXT);
CREATE INDEX IF NOT EXISTS ix_user_sessions_uid ON user_sessions(uid, state);
"""

def migrate():
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        for col in ("prev_login", "prev_login_ip", "last_login_ip"):
            if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT")

# ------------------------------------------------------------------ settings
_C = {"t": 0.0, "v": {}}
def cfg():
    if time.time() - _C["t"] > 5:
        v = {r["k"]: r["v"] for r in q("SELECT k, v FROM settings WHERE k LIKE 'session\\_%' ESCAPE '\\'")}
        _C.update(t=time.time(), v=v)
    return _C["v"]

def get(key):
    try: return max(0, int(float(cfg().get(key) or 0)))
    except ValueError: return 0

def live(key): return get(key)
def write(key, value): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(int(value)))); _C["t"] = 0.0

def row_warn(key, cur, new):
    if key.startswith("session_limit") or key == "session_concurrent_max":
        return "lower than now: accounts above the limit lose their oldest sessions at their next sign-in" if (new and (not cur or new < cur)) else ""
    if key == "session_lock_minutes" and new and (not cur or new < cur): return "sessions idle longer than this are locked and ask for the password at their next request (nobody is signed out by the change)"
    return ""

def role_class(u):
    if u.get("platform_admin"): return "admin"
    if q("SELECT 1 FROM org_members WHERE username=? AND role='tenant_admin' LIMIT 1", (u.get("username"),), one=True): return "tenant_admin"
    return "user"

def limit_for(u):
    own = get("session_limit_" + role_class(u))
    return own or get("session_concurrent_max")

# ------------------------------------------------------------------ registry
def _ip(request):
    try: return ag.client_ip(request)
    except Exception: return ""

def active_rows(uid=None):
    n = time.time()
    sql = ("SELECT s.*, u.username FROM user_sessions s JOIN users u ON u.id=s.uid WHERE s.state!='ended' AND s.created>? AND s.last_seen>? AND s.epoch=COALESCE(u.sess_epoch,0)"
           + (" AND s.uid=?" if uid else "") + " ORDER BY s.created")
    return q(sql, (n - ag.absolute_secs(), n - ag.idle_secs()) + ((uid,) if uid else ()))

def end(sid, reason, created=None):
    n = time.time()
    ex("UPDATE user_sessions SET state='ended', ended=?, reason=? WHERE sid=?", (n, reason, sid))
    ex("INSERT OR REPLACE INTO revoked_session(sid, exp) VALUES(?,?)", (sid, float(created or n) + ag.absolute_secs() + 60))

def register(request, uid, u):
    """Record this sign-in and enforce the concurrent-session limit (the oldest sessions end first)."""
    from ..main import audit
    s = request.session; n = time.time()
    if not s.get(ag.SID_KEY): s[ag.SID_KEY] = secrets.token_urlsafe(16)
    if s.get(ag.LOGIN_TS_KEY) is None: s[ag.LOGIN_TS_KEY] = n
    ex("DELETE FROM user_sessions WHERE created<?", (n - ag.absolute_secs() - 86400,))
    lim = limit_for(u)
    if lim:
        rows = active_rows(uid)
        while len(rows) >= lim:
            old = rows.pop(0); end(old["sid"], "limit", old["created"])
            audit(u, f"session ended: concurrent-session limit ({lim}) reached for {u['username']}; oldest session (from {old.get('ip') or '?'}) signed out")
    ex("INSERT OR REPLACE INTO user_sessions(sid,ref,uid,created,last_seen,ip,ua,epoch,state) VALUES(?,?,?,?,?,?,?,?, 'active')",
       (s[ag.SID_KEY], secrets.token_hex(6), uid, float(s[ag.LOGIN_TS_KEY]), n, _ip(request), (request.headers.get("user-agent") or "")[:200], int(u.get("sess_epoch") or 0)))

def on_sign_in(request, uid):
    """Called by main.bind_session for every sign-in path: last sign-in capture, then the registry."""
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u: return
    prev, pip = u.get("last_login"), u.get("last_login_ip")
    if prev:
        try: since = dt.datetime.fromisoformat(str(prev)[:19]).timestamp()
        except ValueError: since = 0
        fails = (q("SELECT COUNT(*) n FROM auth_event WHERE kind IN ('LOGIN_FAIL','MFA_FAIL') AND LOWER(username)=? AND ts>?", (u["username"].lower(), since), one=True) or {}).get("n", 0)
        request.session["_prev"] = {"ts": str(prev)[:19], "ip": pip or "", "fails": fails}
    ex("UPDATE users SET prev_login=?, prev_login_ip=?, last_login_ip=? WHERE id=?", (prev, pip, _ip(request), uid))
    register(request, uid, u)

def touch(sess):
    sid, n = sess.get(ag.SID_KEY), time.time()
    if not sid or n - float(sess.get("_reg_t") or 0) < 30: return
    sess["_reg_t"] = n
    ex("UPDATE user_sessions SET last_seen=? WHERE sid=? AND state!='ended'", (n, sid))

def ended_message(sid):
    r = q("SELECT reason FROM user_sessions WHERE sid=?", (sid,), one=True) if sid else None
    return {"limit": "Signed out: this account signed in somewhere else and reached its session limit", "admin": "Signed out: an administrator ended this session",
            "user": "Signed out: this session was ended from another session", "logout": "Please sign in again"}.get((r or {}).get("reason"), "Please sign in again")

def mark_logout(sid):
    if sid: ex("UPDATE user_sessions SET state='ended', ended=?, reason='logout' WHERE sid=?", (time.time(), sid))

# ------------------------------------------------------------------ idle lock
def lock(sess, why="idle"):
    sess["_locked"] = 1; sid = sess.get(ag.SID_KEY)
    if sid: ex("UPDATE user_sessions SET state='locked' WHERE sid=? AND state='active'", (sid,))
    u = q("SELECT username FROM users WHERE id=?", (sess.get("uid"),), one=True)
    if u:
        from ..main import audit; audit(u, f"session locked ({why}); the session stays signed in and asks for the password again")

def gate(request, sess, path):
    """None to carry on, or a response when this session is locked. Called by the session middleware for signed-in, non-public requests."""
    from ..security import LAST_SEEN_KEY
    ls = get("session_lock_minutes") * 60; last = sess.get(LAST_SEEN_KEY)
    if not sess.get("_locked") and ls and last is not None and time.time() - float(last) > ls: lock(sess)
    if not sess.get("_locked") or path in LOCK_OK or path.startswith("/static/"): return None
    if request.method == "GET" and not path.startswith("/api/"):
        return RedirectResponse("/lock?next=" + quote(path + ("?" + request.url.query if request.url.query else ""), safe="/?=&"), 303)
    return JSONResponse({"detail": "Session locked: enter your password to continue"}, status_code=423)

def _next(n): return n if n.startswith("/") and not n.startswith("//") and "\\" not in n else "/"

def _lock_page(request, error="", nxt="/", status=200):
    from ..main import T, _login_ctx
    from . import mfa
    u = q("SELECT * FROM users WHERE id=?", (request.session.get("uid"),), one=True) or {}
    ctx = _login_ctx(request, error); ctx.update(name=u.get("name") or u.get("username", ""), next=nxt, local=(u.get("source") or "local") == "local", totp=mfa.user_has_totp(u))
    return T.TemplateResponse(request, "lock.html", ctx, status_code=status)

@router.get("/lock")
def lock_page(request: Request, next: str = "/"):
    s = request.session
    if not s.get("uid"): return RedirectResponse("/login", 303)
    if not s.get("_locked"): return RedirectResponse(_next(next), 303)
    return _lock_page(request, nxt=_next(next))

@router.post("/lock/now")
def lock_now(request: Request):
    if not request.session.get("uid"): return RedirectResponse("/login", 303)
    lock(request.session, "locked by the user"); return RedirectResponse("/lock", 303)

@router.post("/lock/unlock")
def unlock(request: Request, password: str = Form(""), code: str = Form(""), next: str = Form("/")):
    from ..main import audit
    from . import mfa
    s = request.session; uid = s.get("uid"); nxt = _next(next)
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None
    if not u: return RedirectResponse("/login", 303)
    if not s.get("_locked"): return RedirectResponse(nxt, 303)
    if ag.blocked_seconds(request, u["username"]): return _lock_page(request, "Too many failed attempts. Try again later.", nxt, 429)
    ok = (u.get("source") or "local") == "local" and ag.verify_password(u, password)
    if ok and mfa.user_has_totp(u): ok = mfa.verify_totp_once(u, code)
    if not ok:
        ag.register_failure(request, u["username"], "unlock_bad_credentials"); audit(u, "session unlock failed")
        return _lock_page(request, "Wrong password" + (" or code" if mfa.user_has_totp(u) else ""), nxt, 401)
    ag.register_success(request, u["username"])
    from ..security import touch_session
    s.pop("_locked", None); touch_session(s); ex("UPDATE user_sessions SET state='active', last_seen=? WHERE sid=? AND state='locked'", (time.time(), s.get(ag.SID_KEY)))
    audit(u, "session unlocked")
    return RedirectResponse(nxt, 303)

# ------------------------------------------------------------------ pages
from ..main import user, render, audit
from . import tenancy as _ten

def _fmt(ts): return dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
def _go(path, msg=""): return RedirectResponse(path + (f"?msg={quote(msg)}" if msg else ""), 303)
def _view(rows, mine_sid=None):
    return [dict(ref=r["ref"], user=r["username"], since=_fmt(r["created"]), seen=_fmt(r["last_seen"]), ip=r.get("ip") or "", ua=(r.get("ua") or "")[:60], state=r["state"], current=(r["sid"] == mine_sid)) for r in rows]

@router.get("/me/sessions")
def mine(request: Request, msg: str = "", u=Depends(user)):
    prev = {"ts": u.get("prev_login") or "", "ip": u.get("prev_login_ip") or ""}
    return render(request, "sessions.html", u, admin=False, msg=msg, rows=_view(active_rows(u["id"]), request.session.get(ag.SID_KEY)), prev=prev, cur={"ts": u.get("last_login") or "", "ip": u.get("last_login_ip") or ""})

@router.post("/me/sessions/end")
def end_mine(request: Request, u=Depends(user), ref: str = Form("")):
    r = q("SELECT * FROM user_sessions WHERE ref=? AND uid=? AND state!='ended'", (ref, u["id"]), one=True)
    if not r or r["sid"] == request.session.get(ag.SID_KEY): return _go("/me/sessions", "Pick another session (use Sign out for this one)")
    end(r["sid"], "user", r["created"]); audit(u, f"session ended by its owner (from {r.get('ip') or '?'})"); return _go("/me/sessions", "Session ended")

@router.post("/me/sessions/end-others")
def end_others(request: Request, u=Depends(user)):
    me = request.session.get(ag.SID_KEY); n = 0
    for r in active_rows(u["id"]):
        if r["sid"] != me: end(r["sid"], "user", r["created"]); n += 1
    audit(u, f"sessions ended by their owner: {n} other session(s)"); return _go("/me/sessions", f"{n} other session(s) ended")

@router.get("/settings/sessions")
def admin_page(request: Request, msg: str = "", u=Depends(user)):
    _ten.require_platform(u)
    from . import profiles as P
    return render(request, "sessions.html", u, admin=True, msg=msg, rows=_view(active_rows(), request.session.get(ag.SID_KEY)), prev=None, cur=None,
                  fields=[(k, lab, lo, hi, get(k), P.governed(k)) for k, (lab, lo, hi) in KEYS.items()], idle=ag.idle_secs() // 60)

@router.post("/settings/sessions")
def admin_save(request: Request, u=Depends(user), session_concurrent_max: str = Form("0"), session_limit_admin: str = Form("0"), session_limit_tenant_admin: str = Form("0"),
               session_limit_user: str = Form("0"), session_lock_minutes: str = Form("0")):
    _ten.require_platform(u)
    from . import profiles as P
    form = dict(session_concurrent_max=session_concurrent_max, session_limit_admin=session_limit_admin, session_limit_tenant_admin=session_limit_tenant_admin,
                session_limit_user=session_limit_user, session_lock_minutes=session_lock_minutes); new = {}
    for k, (lab, lo, hi) in KEYS.items():
        try: v = int(form[k].strip())
        except ValueError: return _go("/settings/sessions", f"{lab}: must be a whole number")
        why = P.check_value(P.registry()[k], v)
        if why: return _go("/settings/sessions", f"{lab}: {why}")
        new[k] = v
    ch = [k for k, v in new.items() if v != get(k)]
    for k in ch: write(k, new[k]); P.note_change(k)
    audit(u, "session controls saved: " + (", ".join(f"{k}={new[k]}" for k in ch) or "no change"))
    return _go("/settings/sessions", "Saved. Limits apply at the next sign-in; the lock applies to idle sessions at their next request.")

@router.post("/settings/sessions/end")
def admin_end(request: Request, u=Depends(user), ref: str = Form("")):
    _ten.require_platform(u)
    r = q("SELECT s.*, x.username FROM user_sessions s JOIN users x ON x.id=s.uid WHERE s.ref=? AND s.state!='ended'", (ref,), one=True)
    if not r: return _go("/settings/sessions", "No such session")
    end(r["sid"], "admin", r["created"]); audit(u, f"session ended by an administrator: {r['username']} (from {r.get('ip') or '?'})")
    return _go("/settings/sessions", "Session ended")
