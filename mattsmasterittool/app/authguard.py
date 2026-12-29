"""Sign-in protection for an internet-facing MMIT: lockouts with exponential backoff, constant-time login, session hardening,
admin IP allowlist, a fail2ban-friendly auth log and deduplicated attack alerts.

Design notes
- Failures are counted in SQLite (shared by every worker, survives restarts) on three keys at once:
    pair     = client address + account name   (a person fat-fingering a password)
    account  = account name from any address    (distributed guessing against one account)
    address  = client address, any account      (credential stuffing from one source)
  Hitting a threshold locks that key. Each repeat lock inside 24 h doubles the duration (60 s, 2 m, 4 m ... capped, default 1 h).
  Locks are keyed on the typed name whether or not the account exists, so a lock never reveals which accounts are real.
- A locked key refuses every attempt, including a correct password, until the lock ends or an admin unlocks it (audit-logged).
- The client address is request.client.host only. uvicorn --proxy-headers (with --forwarded-allow-ips set to the reverse proxy) is the
  one place that decides whether X-Forwarded-For is believed; this module never reads that header itself, so a direct caller cannot
  spoof an address to dodge the limits.
- Alerts: at most one AUTH_ATTACK alert per day (details live on Admin > Sign-in security) and one AUTH_SUSPECT_LOGIN per
  account per day (a correct password right after a burst of failures). Nothing here sends a mail per attempt.
"""
from __future__ import annotations
import ipaddress, logging, logging.handlers, os, re, secrets, time
import bcrypt
from .db import conn, DATA_DIR

log = logging.getLogger("mmit.authguard")

WINDOW = 15 * 60               # failures older than this stop counting
STRIKE_MEMORY = 24 * 3600      # repeat locks inside this window escalate
SESSION_ABSOLUTE_DEFAULT_H = 12
SESSION_ABSOLUTE_MAX_H = 72   # the largest value the setting accepts; the signed cookie must be valid at least this long (the real limit is enforced from the login time in session_problem)
SESSION_IDLE_DEFAULT_MIN = 120
MFA_PENDING_SECS = 5 * 60

DEFAULTS = {
    "sec_lock_threshold_account": "10",
    "sec_lock_threshold_address": "30",
    "sec_lock_threshold_pair": "5",
    "sec_lock_max_minutes": "60",
    "sec_session_absolute_hours": str(SESSION_ABSOLUTE_DEFAULT_H),
    "sec_session_idle_minutes": str(SESSION_IDLE_DEFAULT_MIN),
}

# ------------------------------------------------------------------ settings (cached 10 s; the settings table is the source of truth)
_cache: dict = {"t": 0.0, "v": {}}

def _settings() -> dict:
    now = time.time()
    if now - _cache["t"] < 10:
        return _cache["v"]
    v = {}
    try:
        with conn() as c:
            for k, val in c.execute("SELECT k, v FROM settings WHERE k LIKE 'sec\\_%' ESCAPE '\\'"):
                v[k] = val
    except Exception:
        v = _cache["v"]
    _cache.update(t=now, v=v)
    return v

def flush_cache() -> None:
    _cache["t"] = 0.0

def setting(key: str) -> str:
    """Admin-saved value, else the MMIT_<NAME> environment override (MMIT_LOCK_THRESHOLD_ADDRESS for sec_lock_threshold_address;
    the test harness raises the address/account thresholds because every test client shares 127.0.0.1), else the default."""
    val = _settings().get(key)
    if val in (None, ""):
        val = os.environ.get("MMIT_" + key[4:].upper()) if key.startswith("sec_") else None
    if val in (None, "") and key in ("sec_lock_threshold_account", "sec_lock_max_minutes"):   # B-06: the profile's lockout parameters apply when no setting is saved
        try:
            from .p4 import pwpolicy
            val = pwpolicy.lockout_param(key)
        except Exception:
            val = None
    return str(val) if val not in (None, "") else DEFAULTS.get(key, "")

def int_setting(key: str) -> int:
    try:
        return max(1, int(float(setting(key))))
    except ValueError:
        return max(1, int(float(DEFAULTS[key])))

# ------------------------------------------------------------------ schema (idempotent)
def migrate() -> None:
    with conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS auth_fail(scope TEXT NOT NULL, k TEXT NOT NULL, ts REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_auth_fail ON auth_fail(scope, k, ts);
            CREATE TABLE IF NOT EXISTS auth_lock(scope TEXT NOT NULL, k TEXT NOT NULL, until REAL NOT NULL, strikes INTEGER NOT NULL DEFAULT 1,
                created REAL NOT NULL, reason TEXT, PRIMARY KEY(scope, k));
            CREATE TABLE IF NOT EXISTS auth_event(id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, ip TEXT, username TEXT, detail TEXT);
            CREATE INDEX IF NOT EXISTS ix_auth_event_ts ON auth_event(ts);
            CREATE TABLE IF NOT EXISTS revoked_session(sid TEXT PRIMARY KEY, exp REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS session_floor(uid INTEGER PRIMARY KEY, not_before REAL NOT NULL);
            DROP TABLE IF EXISTS login_fail;
            DROP TABLE IF EXISTS login_lock;
            """
        )

# ------------------------------------------------------------------ client address and the auth log
def client_ip(request) -> str:
    """Peer address as resolved by uvicorn (proxy headers are only honoured for --forwarded-allow-ips). Never read X-Forwarded-For here."""
    return ((request.client.host if request.client else "") or "unknown")[:64]

_SAFE_NAME = re.compile(r"[^\w.@+\-\\]")

def _clean(s: str, n: int = 64) -> str:
    return _SAFE_NAME.sub("?", s or "")[:n]

_authlog: logging.Logger | None = None

def _auth_logger() -> logging.Logger:
    """One line per event: '<iso time> mmit-auth: <EVENT> ip=<addr> user="<name>" key=value ...' (see docs/security/fail2ban)."""
    global _authlog
    if _authlog is not None:
        return _authlog
    lg = logging.getLogger("mmit.auth")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    fmt = logging.Formatter("%(asctime)s mmit-auth: %(message)s", "%Y-%m-%dT%H:%M:%S%z")
    sh = logging.StreamHandler()   # stderr -> journald under systemd, docker logs in the container
    sh.setFormatter(fmt)
    lg.addHandler(sh)
    path = os.environ.get("MMIT_AUTH_LOG", os.path.join(DATA_DIR, "auth.log"))
    if path:
        try:
            fh = logging.handlers.RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=5)
            fh.setFormatter(fmt)
            lg.addHandler(fh)
            try:
                os.chmod(path, 0o640)
            except OSError:
                pass
        except OSError:
            log.warning("auth log file %s not writable; logging to stderr only", path)
    _authlog = lg
    return lg

_AUDITED = {"ADMIN_IP_BLOCKED": ("sign-in refused from a non-admin network", "failure"), "LOCKOUT": ("sign-in lockout started", "failure"),
            "LOGIN_FAIL": ("sign-in failed", "failure"), "LOGOUT": ("logout", "success"), "MFA_FAIL": ("MFA code rejected", "failure")}

def log_event(kind: str, request, username: str = "", **kv) -> None:
    """Write the auth log line and keep a row for the Sign-in security page. Never raises."""
    ip = client_ip(request) if request is not None else "-"
    extra = "".join(f" {k}={_clean(str(v), 80)}" for k, v in kv.items())
    try:
        _auth_logger().info('%s ip=%s user="%s"%s', kind, ip, _clean(username), extra)
    except Exception:
        pass
    try:
        with conn() as c:
            c.execute("INSERT INTO auth_event(ts, kind, ip, username, detail) VALUES(?,?,?,?,?)",
                      (time.time(), kind, ip, _clean(username), extra.strip()))
            if secrets.randbelow(200) == 0:   # housekeeping: 30 days / last 20k events, stale counters, expired revocations
                c.execute("DELETE FROM auth_event WHERE ts < ? OR id < (SELECT IFNULL(MAX(id),0) - 20000 FROM auth_event)", (time.time() - 30 * 86400,))
                c.execute("DELETE FROM auth_fail WHERE ts < ?", (time.time() - WINDOW,))
                c.execute("DELETE FROM revoked_session WHERE exp < ?", (time.time(),))
    except Exception:
        log.exception("auth_event write failed")
    a = _AUDITED.get(kind)
    if a:   # AU-2: failed sign-ins, lockouts and sign-outs are audit events too (source address and session come with the row)
        try:
            from . import auditrec
            auditrec.record(_clean(username)[:64] or "(unknown)", a[0] + extra, event_type="auth", outcome=a[1], src_ip=ip)
        except Exception:
            log.exception("audit write failed")

# ------------------------------------------------------------------ password check with constant-ish timing
_DUMMY = {}
def _dummy_hash():
    from . import pwhash
    t = pwhash.target()
    if t not in _DUMMY: _DUMMY[t] = pwhash.hashpw("mmit-timing-equaliser", t) if t == "pbkdf2" else bcrypt.hashpw(b"mmit-timing-equaliser", bcrypt.gensalt()).decode()
    return _DUMMY[t]

def verify_password(user_row, password: str) -> bool:
    """Password check that costs the same whether or not the account exists (no user enumeration by timing).
    A hash in an older scheme (bcrypt when the target is PBKDF2-SHA256, or fewer iterations) is replaced after a successful check (B-20)."""
    from .db import checkpw
    from . import pwhash
    h = user_row.get("pw_hash") if user_row else None
    if not h:
        checkpw(password or "", _dummy_hash())
        return False
    ok = bool(checkpw(password or "", h))
    if ok and user_row.get("id") and (user_row.get("source") or "local") == "local" and pwhash.needs_rehash(h):
        try:
            from .db import conn
            old_scheme = pwhash.scheme(h)
            new_scheme = pwhash.target()
            with conn() as c: c.execute("UPDATE users SET pw_hash=? WHERE id=? AND pw_hash=?", (pwhash.hashpw(password), user_row["id"], h))
            log.info("password hash upgraded to %s for user id %s", new_scheme, user_row["id"])
            try:
                from . import auditrec
                auditrec.record(user_row.get("username") or f"uid:{user_row['id']}",
                                f"auth: password hash transparently upgraded ({old_scheme} -> {new_scheme})",
                                event_type="auth.password_rehash", outcome="success", target=str(user_row["id"]))
            except Exception:
                log.debug("password re-hash audit record skipped", exc_info=True)
        except Exception: log.exception("password re-hash failed")
    return ok

# ------------------------------------------------------------------ lockouts
def _keys(request, username: str):
    ip = client_ip(request)
    un = (username or "").strip().lower()[:128]
    return (("pair", f"{ip}|{un}"), ("account", un), ("address", ip))

def _threshold(scope: str) -> int:
    return int_setting({"pair": "sec_lock_threshold_pair", "account": "sec_lock_threshold_account", "address": "sec_lock_threshold_address"}[scope])

def blocked_seconds(request, username: str) -> int:
    """Seconds until the longest active lock covering this attempt ends; 0 when the attempt may proceed."""
    now = time.time()
    left = 0
    try:
        with conn() as c:
            for scope, k in _keys(request, username):
                row = c.execute("SELECT until FROM auth_lock WHERE scope=? AND k=?", (scope, k)).fetchone()
                if row and float(row[0]) > now:
                    left = max(left, int(float(row[0]) - now) + 1)
    except Exception:
        log.exception("lock lookup failed")
    return left

def register_failure(request, username: str, reason: str = "bad_credentials") -> None:
    now = time.time()
    locked_now = []
    try:
        with conn() as c:
            for scope, k in _keys(request, username):
                c.execute("INSERT INTO auth_fail(scope, k, ts) VALUES(?,?,?)", (scope, k, now))
                c.execute("DELETE FROM auth_fail WHERE scope=? AND k=? AND ts<?", (scope, k, now - WINDOW))
                n = c.execute("SELECT COUNT(*) FROM auth_fail WHERE scope=? AND k=? AND ts>=?", (scope, k, now - WINDOW)).fetchone()[0]
                if n < _threshold(scope):
                    continue
                prev = c.execute("SELECT strikes, created FROM auth_lock WHERE scope=? AND k=?", (scope, k)).fetchone()
                strikes = int(prev[0]) + 1 if prev and now - float(prev[1]) < STRIKE_MEMORY else 1
                secs = min((300 if scope == "address" else 60) * (2 ** (strikes - 1)), int_setting("sec_lock_max_minutes") * 60)
                c.execute("INSERT OR REPLACE INTO auth_lock(scope, k, until, strikes, created, reason) VALUES(?,?,?,?,?,?)",
                          (scope, k, now + secs, strikes, now, reason))
                c.execute("DELETE FROM auth_fail WHERE scope=? AND k=?", (scope, k))
                locked_now.append((scope, k, secs, strikes))
    except Exception:
        log.exception("register_failure failed")
    log_event("MFA_FAIL" if reason.startswith("mfa") else "LOGIN_FAIL", request, username, reason=reason)
    for scope, k, secs, strikes in locked_now:
        log_event("LOCKOUT", request, username, scope=scope, seconds=secs, strikes=strikes)
    if locked_now:
        _maybe_alert_attack()

def register_success(request, username: str) -> None:
    """Clear this address+account pair only (not the address or account totals: a stuffer who guesses one password must not reset them)."""
    k = f"{client_ip(request)}|{(username or '').strip().lower()[:128]}"
    recent = 0
    try:
        with conn() as c:
            c.execute("DELETE FROM auth_fail WHERE scope='pair' AND k=?", (k,))
            c.execute("DELETE FROM auth_lock WHERE scope='pair' AND k=?", (k,))
            recent = c.execute("SELECT COUNT(*) FROM auth_event WHERE kind IN ('LOGIN_FAIL','MFA_FAIL') AND username=? AND ts>=?",
                               (_clean(username), time.time() - 3600)).fetchone()[0]
    except Exception:
        log.exception("register_success failed")
    if recent >= 8:
        _maybe_alert_suspect(username, recent)

def list_locks() -> list[dict]:
    now = time.time()
    with conn() as c:
        rows = c.execute("SELECT scope, k, until, strikes, created, reason FROM auth_lock WHERE until>? ORDER BY until DESC", (now,)).fetchall()
    return [dict(scope=r[0], key=r[1], until=r[2], strikes=r[3], created=r[4], reason=r[5], seconds_left=int(r[2] - now)) for r in rows]

def unlock(scope: str, key: str, who: str) -> bool:
    """Admin unlock: clears the lock and its strike history. The caller also writes the MMIT audit row."""
    with conn() as c:
        n = c.execute("DELETE FROM auth_lock WHERE scope=? AND k=?", (scope, key)).rowcount
        c.execute("DELETE FROM auth_fail WHERE scope=? AND k=?", (scope, key))
    if n:
        detail = f"scope={scope} target={_clean(key, 90)}"
        try:
            _auth_logger().info('UNLOCK by="%s" %s', _clean(who), detail)
        except Exception:
            pass
        with conn() as c:
            c.execute("INSERT INTO auth_event(ts, kind, ip, username, detail) VALUES(?,?,?,?,?)", (time.time(), "UNLOCK", "-", _clean(who), detail))
    return bool(n)

def recent_events(limit: int = 100) -> list[dict]:
    with conn() as c:
        rows = c.execute("SELECT ts, kind, ip, username, detail FROM auth_event ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(ts=r[0], kind=r[1], ip=r[2], username=r[3], detail=r[4]) for r in rows]

def summary(hours: int = 24) -> dict:
    since = time.time() - hours * 3600
    with conn() as c:
        f = c.execute("SELECT COUNT(*), COUNT(DISTINCT ip), COUNT(DISTINCT username) FROM auth_event WHERE kind IN ('LOGIN_FAIL','MFA_FAIL') AND ts>=?", (since,)).fetchone()
        locks = c.execute("SELECT COUNT(*) FROM auth_event WHERE kind='LOCKOUT' AND ts>=?", (since,)).fetchone()[0]
    return dict(failures=f[0], addresses=f[1], accounts=f[2], lockouts=locks, hours=hours)

# ------------------------------------------------------------------ alerts (deduplicated, never one per attempt)
def _already_alerted(kind: str, like: str | None = None) -> bool:
    try:
        with conn() as c:
            if like:
                row = c.execute("SELECT 1 FROM alerts WHERE kind=? AND message LIKE ? AND ts > datetime('now','localtime','-1 day') LIMIT 1", (kind, like)).fetchone()
            else:
                row = c.execute("SELECT 1 FROM alerts WHERE kind=? AND ts > datetime('now','localtime','-1 day') LIMIT 1", (kind,)).fetchone()
        return bool(row)
    except Exception:
        return True   # when in doubt, stay quiet

def _maybe_alert_attack() -> None:
    if _already_alerted("AUTH_ATTACK"):
        return
    s = summary(24)
    try:
        from . import alerts
        alerts.fire("AUTH_ATTACK", "High",
                    f"Repeated failed sign-ins were locked out: {s['failures']} failures from {s['addresses']} address(es) against "
                    f"{s['accounts']} account name(s) in the last 24 hours. Review Admin > Sign-in security. One alert per day; later activity is listed there.")
    except Exception:
        log.exception("attack alert failed")

def _maybe_alert_suspect(username: str, failures: int) -> None:
    tag = _clean(username)
    if _already_alerted("AUTH_SUSPECT_LOGIN", f"%account {tag} %"):
        return
    try:
        from . import alerts
        alerts.fire("AUTH_SUSPECT_LOGIN", "High",
                    f"Sign-in succeeded for account {tag} right after {failures} failed attempts in the last hour. Confirm it was the owner; reset the password if unsure.")
    except Exception:
        log.exception("suspect-login alert failed")

# ------------------------------------------------------------------ admin IP allowlist
def parse_allowlist(text: str):
    """-> (networks, bad_tokens). Accepts addresses and CIDR ranges separated by commas, spaces or newlines."""
    nets, bad = [], []
    for tok in re.split(r"[,\s;]+", (text or "").strip()):
        if not tok:
            continue
        try:
            nets.append(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            bad.append(tok)
    return nets, bad

def ip_in(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)

def allowlist_nets():
    txt = setting("sec_admin_ip_allowlist")
    return parse_allowlist(txt)[0] if txt else []

def is_admin_row(u) -> bool:
    if not u:
        return False
    if u.get("platform_admin"):
        return True
    from .db import canon_groups
    return "Admin" in canon_groups(u.get("groups") or "")

def admin_ip_ok(request, user_row) -> bool:
    """False when an allowlist is set, the account is an administrator and the caller is outside it."""
    nets = allowlist_nets()
    if not nets or not is_admin_row(user_row):
        return True
    return ip_in(client_ip(request), nets)

# ------------------------------------------------------------------ sessions: rotation, absolute timeout, revocation
SID_KEY, LOGIN_TS_KEY = "_sid", "_login_ts"

def new_session(request, **values) -> None:
    """Replace the whole session with a fresh identity (drops stale keys such as a half-finished MFA step or a preview role)."""
    keep = {k: request.session[k] for k in ("_csrf", "banner_ack") if k in request.session}   # banner_ack: the pre-sign-in consent acknowledgement survives the fresh session
    request.session.clear()
    request.session.update(keep)
    request.session[SID_KEY] = secrets.token_urlsafe(16)
    request.session[LOGIN_TS_KEY] = time.time()
    request.session.update(values)

def absolute_secs() -> int:
    return int_setting("sec_session_absolute_hours") * 3600

def idle_secs() -> int:
    env = os.environ.get("MMIT_SESSION_IDLE_SECS")
    if env and not _settings().get("sec_session_idle_minutes"):
        try:
            return max(60, int(env))
        except ValueError:
            pass
    return int_setting("sec_session_idle_minutes") * 60

def session_problem(session) -> str | None:
    """Reason this signed-in session must end, or None. Also stamps sessions created by login paths that predate new_session()."""
    uid = session.get("uid")
    if not uid:
        return None
    now = time.time()
    if not session.get(SID_KEY):
        session[SID_KEY] = secrets.token_urlsafe(16)
    lt = session.get(LOGIN_TS_KEY)
    if lt is None:
        session[LOGIN_TS_KEY] = lt = now
    abs_s = absolute_secs()
    try:
        from .p4 import sessions as _ss
        with conn() as c:
            ur = c.execute("SELECT id, username, platform_admin, groups FROM users WHERE id=?", (uid,)).fetchone()
        if ur:
            abs_s = _ss.absolute_secs_for({"id": ur[0], "username": ur[1], "platform_admin": ur[2], "groups": ur[3]})
    except Exception:
        pass
    if now - float(lt) > abs_s:
        return "absolute"
    try:
        with conn() as c:
            if c.execute("SELECT 1 FROM revoked_session WHERE sid=?", (session[SID_KEY],)).fetchone():
                return "revoked"
            fl = c.execute("SELECT not_before FROM session_floor WHERE uid=?", (uid,)).fetchone()
            if fl and float(lt) < float(fl[0]):
                return "revoked"
    except Exception:
        log.exception("session revocation lookup failed")
    return None

def revoke_session(session) -> None:
    """Logout: make this exact signed cookie useless even if someone copied it."""
    sid, lt = session.get(SID_KEY), session.get(LOGIN_TS_KEY) or time.time()
    if not sid:
        return
    try:
        from .p4 import sessions; sessions.mark_logout(sid)
    except Exception:
        log.exception("session registry update failed")
    try:
        with conn() as c:
            c.execute("INSERT OR REPLACE INTO revoked_session(sid, exp) VALUES(?,?)", (sid, float(lt) + absolute_secs() + 60))
    except Exception:
        log.exception("session revoke failed")

def revoke_user_sessions(uid: int) -> None:
    """Sign a user out everywhere (call on password change/reset, disable, role change): sessions issued before now stop working."""
    with conn() as c:
        c.execute("INSERT OR REPLACE INTO session_floor(uid, not_before) VALUES(?,?)", (uid, time.time()))

def mfa_pending_ok(session) -> bool:
    """A pending second-factor step ends after its time limit, or when the user's sessions were revoked after it started."""
    t = session.get("mfa_ts")
    uid = session.get("mfa_uid")
    if not (bool(uid) and (t is None or time.time() - float(t) <= MFA_PENDING_SECS)):
        return False
    started = t if t is not None else session.get(LOGIN_TS_KEY)
    try:
        with conn() as c:
            fl = c.execute("SELECT not_before FROM session_floor WHERE uid=?", (uid,)).fetchone()
    except Exception:
        log.exception("pending MFA revocation lookup failed")
        return False
    if fl and (started is None or float(started) < float(fl[0])):
        return False
    return True

# ------------------------------------------------------------------ API docs exposure
def docs_allowed(session) -> bool:
    """/docs, /redoc and /openapi.json list every route; only signed-in administrators (or MMIT_API_DOCS=1) may read them."""
    if os.environ.get("MMIT_API_DOCS", "").lower() in ("1", "true", "yes"):
        return True
    uid = session.get("uid") if session is not None else None
    if not uid:
        return False
    try:
        with conn() as c:
            r = c.execute("SELECT platform_admin, groups FROM users WHERE id=? AND IFNULL(active,1)=1", (uid,)).fetchone()
        return bool(r) and is_admin_row({"platform_admin": r[0], "groups": r[1]})
    except Exception:
        return False
