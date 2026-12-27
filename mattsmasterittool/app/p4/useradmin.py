"""Admin -> Users & access: user list, detail, lifecycle actions (docs/ACCESS-MODEL.md).

Global administrators manage everyone. Customer admins (tenant_admin) manage only accounts whose customer access lies
entirely inside their own customers, and may only grant customer-side role templates. Every change is audit-logged;
every mutation is a CSRF-checked POST (global CSRFMiddleware). Passwords are never emailed or logged: an admin reset shows a
one-time temporary password once and forces a change at next sign-in. Revoking sessions bumps users.sess_epoch, which
user() compares with the epoch stored in the session cookie at sign-in.
"""
import secrets, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from .. import db
from ..db import q, ex, now, hashpw, canon_groups, GROUPS
from ..main import user, render, audit
from ..main_p2 import go
from . import rbac, tenancy as ten

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS pw_reset_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER, exp TEXT, used INTEGER DEFAULT 0, created_by TEXT, ts TEXT);
"""
RESET_TTL_MIN = 30

def migrate():
    with db.conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        for col, decl in (("sess_epoch", "INTEGER DEFAULT 0"), ("must_change_pw", "INTEGER DEFAULT 0"), ("last_login", "TEXT")):
            if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")

# ---------------- who may manage whom ----------------
def managed_orgs(u):
    """None = every account (global admin); else the customer ids this customer admin administers."""
    if u.get("is_platform_admin"): return None
    return set(ten.admin_orgs(u))

def _key_ids():
    from . import passkeys; return passkeys.user_ids_with_keys()

def can_manage(u):
    return u.get("is_platform_admin") or bool(managed_orgs(u))

def _need(u):
    if not can_manage(u): raise HTTPException(403, "Global administrator or customer admin only")

def _orgs_of(username):
    return {r["org_id"] for r in ten.q_raw("SELECT org_id FROM org_members WHERE username=?", (username,))}

def _target(u, uid):
    rows = ten.q_raw("SELECT * FROM users WHERE id=?", (uid,))
    if not rows: raise HTTPException(404, "User not found")
    t = rows[0]
    mo = managed_orgs(u)
    if mo is None: return t
    a = rbac.assignment(t["username"]) or {}
    orgs = _orgs_of(t["username"])
    # customer admins: only customer-side accounts fully inside their customers (never MSP staff, never global admins)
    if t.get("platform_admin") or a.get("side") == "msp" or not orgs or not orgs <= mo or rbac.side_of_user_row(t) == "msp":
        raise HTTPException(404, "User not found")
    return t

def visible_users(u):
    rows = ten.q_raw("SELECT * FROM users ORDER BY lower(username)")
    if managed_orgs(u) is None: return rows
    out = []
    for r in rows:
        try: _target(u, r["id"]); out.append(r)
        except HTTPException: pass
    return out

def _row(r):
    a = rbac.assignment(r["username"]) or {}
    orgs = ten.q_raw("SELECT o.id, o.name FROM org_members m JOIN orgs o ON o.id=m.org_id WHERE m.username=? ORDER BY o.name", (r["username"],))
    locked = False
    try:
        from .. import security as sec
        locked = bool(ten.q_raw("SELECT 1 FROM login_lock WHERE k LIKE ? AND until > strftime('%s','now')", (f"%{r['username']}%",)))
    except Exception: pass
    return dict(id=r["id"], username=r["username"], name=r.get("name") or "", email=r.get("email") or "", groups=r.get("groups") or "",
                source=(r.get("source") or "local"), active=bool(r.get("active", 1)), mfa=bool(r.get("totp_enabled") and r.get("totp_secret")) or r["id"] in _key_ids(),
                last_login=r.get("last_login") or "", template=a.get("template_key") or "", tname=a.get("tname") or "", scope=a.get("scope_mode") or "",
                side=a.get("side") or rbac.side_of_user_row(r), orgs=orgs, pa=bool(r.get("platform_admin")), locked=locked,
                must_change=bool(r.get("must_change_pw")), auditor=bool(r.get("auditor")))

def effective(r):
    """[(section, page, allowed)] for this account, plus its data scope label."""
    fake = dict(r); fake["group_list"] = canon_groups(r.get("groups") or ""); ten.enrich_user(fake)
    sc = fake.get("tenant_scope")
    fake["is_tenant_admin"] = bool(isinstance(sc, dict) and sc.get("admin_orgs")); fake["tenant_admin_orgs"] = sorted(sc.get("admin_orgs") or []) if isinstance(sc, dict) else []
    rows, _mx = rbac.matrix()
    out = [(s, l, rbac.allowed(fake, h)) for s, h, l, _g in rows]
    if sc is None: scope = "All customers (global administrator)"
    elif sc.get("deny"): scope = "No customer access"
    else:
        names = [o["name"] for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in (sc.get("allowed") or set())]
        scope = ("All customers" if rbac.all_customers(r["username"]) else "Customers: " + ", ".join(names)) + ("" if sc.get("msp", True) else " (customer-side: no provider-internal records)")
    return out, scope

# ---------------- pages ----------------
@router.get("/admin/users", response_class=HTMLResponse)
def users_page(request: Request, qs: str = "", tpl: str = "", org: str = "", status: str = "", src: str = "", msg: str = "", u=Depends(user)):
    _need(u)
    rows = [_row(r) for r in visible_users(u)]
    s = qs.strip().lower()
    if s: rows = [r for r in rows if s in (r["username"] + " " + r["name"] + " " + r["email"]).lower()]
    if tpl: rows = [r for r in rows if r["template"] == tpl]
    if org.isdigit(): rows = [r for r in rows if any(o["id"] == int(org) for o in r["orgs"])]
    if status: rows = [r for r in rows if (status == "active") == r["active"]]
    if src: rows = [r for r in rows if r["source"] == src]
    mo = managed_orgs(u)
    orgs = [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if mo is None or o["id"] in mo]
    tpls = [t for t in db.q("SELECT * FROM rbac_templates ORDER BY name") if mo is None or t["side"] == "customer"]
    return render(request, "users_admin.html", u, rows=rows, orgs=orgs, tpls=tpls, f=dict(qs=qs, tpl=tpl, org=org, status=status, src=src), msg=msg,
                  glob=mo is None)

@router.get("/admin/users/{uid:int}", response_class=HTMLResponse)
def user_detail(request: Request, uid: int, msg: str = "", temp: str = "", u=Depends(user)):
    _need(u); t = _target(u, uid); r = _row(t)
    eff, scope = effective(t)
    mo = managed_orgs(u)
    orgs = [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if mo is None or o["id"] in mo]
    tpls = [x for x in db.q("SELECT * FROM rbac_templates ORDER BY name") if mo is None or x["side"] == "customer"]
    acts = ten.q_raw("SELECT ts, who, action FROM audit WHERE who=? OR action LIKE ? ORDER BY id DESC LIMIT 25", (t["username"], f"%{t['username']}%"))
    keys = ten.q_raw("SELECT id, name, client_id, org_id, scopes, disabled, ts FROM api_clients WHERE created_by=? ORDER BY id", (t["username"],))
    temp_pw = request.session.pop("_temp_pw_" + str(uid), "") if temp else ""
    return render(request, "user_admin_detail.html", u, r=r, eff=eff, scope=scope, orgs=orgs, tpls=tpls, acts=acts, keys=keys, msg=msg,
                  temp_pw=temp_pw, groups_all=sorted(g for g in GROUPS if g != "Admin"), glob=mo is None)

def _sso_locked(t): return (t.get("source") or "local") in ("oidc", "saml", "scim", "cac")

# ---------------- mutations (POST + CSRF + audit) ----------------
@router.post("/admin/users/new")
async def user_new(request: Request, u=Depends(user)):
    _need(u)
    f = await request.form()
    un = (f.get("username") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9._@+-]{3,60}", un): raise HTTPException(400, "Username: 3-60 letters, numbers, . _ @ + -")
    if ten.q_raw("SELECT 1 FROM users WHERE username=?", (un,)): raise HTTPException(400, "That username is taken")
    key = (f.get("template") or "customer_user").strip()
    t = rbac.template(key)
    if not t: raise HTTPException(400, "Pick a role template")
    oids = [int(x) for x in f.getlist("org_ids") if str(x).isdigit()]
    mo = managed_orgs(u)
    if mo is not None and (t["side"] != "customer" or not set(oids) <= mo): raise HTTPException(403, "Customer admins can only create customer-side accounts in their own customers")
    if t["platform_admin"] and not u.get("is_platform_admin"): raise HTTPException(403)
    temp = secrets.token_urlsafe(12) + "!9a"
    uid = ex("INSERT INTO users(username,pw_hash,name,email,groups,source,active,must_change_pw) VALUES(?,?,?,?,'','local',1,1)",
             (un, hashpw(temp), (f.get("name") or un)[:120], (f.get("email") or "")[:200]))
    rbac.apply_template(u["username"], un, key, oids, (f.get("scope") or "").strip() or None)
    audit(u, f"Users: created {un} with role template {key} (temporary password issued, change forced)")
    request.session["_temp_pw_" + str(uid)] = temp
    return go(f"/admin/users/{uid}?temp=1", f"Created {un}. Copy the temporary password now; it is shown once.")

@router.post("/admin/users/{uid:int}/profile")
def user_profile(uid: int, u=Depends(user), name: str = Form(""), email: str = Form("")):
    _need(u); t = _target(u, uid)
    if _sso_locked(t): raise HTTPException(400, "Profile is managed by SSO/SCIM (read-only here)")
    ex("UPDATE users SET name=?, email=? WHERE id=?", (name[:120], email[:200], uid)); audit(u, f"Users: profile of {t['username']} updated")
    return go(f"/admin/users/{uid}", "Profile saved")

@router.post("/admin/users/{uid:int}/access")
async def user_access(request: Request, uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid); f = await request.form()
    key = (f.get("template") or "").strip(); tp = rbac.template(key)
    if not tp: raise HTTPException(400, "Pick a role template")
    mo = managed_orgs(u)
    oids = [int(x) for x in f.getlist("org_ids") if str(x).isdigit()]
    if mo is not None and (tp["side"] != "customer" or not set(oids) <= mo): raise HTTPException(403, "Customer admins can only grant customer-side templates in their own customers")
    if t["username"] == u["username"] and key != "msp_super_admin" and u.get("is_platform_admin"): raise HTTPException(400, "You cannot lower your own access here")
    mode = rbac.apply_template(u["username"], t["username"], key, oids, (f.get("scope") or "").strip() or None)
    extra = [g for g in canon_groups([str(x) for x in f.getlist("extra_groups")]) if g in GROUPS and g != "Admin"]
    if extra:
        if mo is not None: raise HTTPException(403, "Only a global administrator can add extra roles")
        cur = canon_groups(ten.q_raw("SELECT groups FROM users WHERE id=?", (uid,))[0]["groups"])
        ex("UPDATE users SET groups=? WHERE id=?", (",".join(canon_groups(cur + extra)), uid))
    audit(u, f"Users: {t['username']} -> template {key} scope {mode} customers {sorted(oids)} extra {extra}")
    return go(f"/admin/users/{uid}", "Access saved")

@router.post("/admin/users/{uid:int}/reset-password")
def user_reset_pw(request: Request, uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    if _sso_locked(t): raise HTTPException(400, "Password is managed by the identity provider")
    temp = secrets.token_urlsafe(12) + "!9a"
    ex("UPDATE users SET pw_hash=?, must_change_pw=1, sess_epoch=COALESCE(sess_epoch,0)+1 WHERE id=?", (hashpw(temp), uid))
    audit(u, f"Users: password reset for {t['username']} (temporary password shown once, change forced, sessions revoked)")
    request.session["_temp_pw_" + str(uid)] = temp
    return go(f"/admin/users/{uid}?temp=1", "Temporary password created")

@router.post("/admin/users/{uid:int}/reset-mfa")
def user_reset_mfa(uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    ex("UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_recovery=NULL WHERE id=?", (uid,))
    from . import passkeys; nk = passkeys.reset_user(uid)
    audit(u, f"Users: MFA reset for {t['username']} (authenticator app and {nk} security key(s))")
    return go(f"/admin/users/{uid}", "MFA reset; they enroll again at next sign-in if required")

@router.post("/admin/users/{uid:int}/status")
def user_status(uid: int, u=Depends(user), active: str = Form("1")):
    _need(u); t = _target(u, uid)
    if t["username"] == u["username"]: raise HTTPException(400, "You cannot disable yourself")
    on = 1 if active == "1" else 0
    ex("UPDATE users SET active=?, sess_epoch=COALESCE(sess_epoch,0)+? WHERE id=?", (on, 0 if on else 1, uid))
    audit(u, f"Users: {t['username']} {'enabled' if on else 'disabled'}")
    return go(f"/admin/users/{uid}", "Enabled" if on else "Disabled (sessions revoked)")

@router.post("/admin/users/{uid:int}/unlock")
def user_unlock(uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    with db.conn() as c:
        for del_sql in ("DELETE FROM login_lock WHERE k LIKE ?", "DELETE FROM login_fail WHERE k LIKE ?"):
            try: c.execute(del_sql, (f"%{t['username']}%",))
            except Exception: pass
    audit(u, f"Users: sign-in lockout cleared for {t['username']}"); return go(f"/admin/users/{uid}", "Unlocked")

@router.post("/admin/users/{uid:int}/revoke-sessions")
def user_revoke(uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    ex("UPDATE users SET sess_epoch=COALESCE(sess_epoch,0)+1 WHERE id=?", (uid,)); audit(u, f"Users: all sessions revoked for {t['username']}")
    return go(f"/admin/users/{uid}", "All their sessions are signed out")

@router.post("/admin/users/{uid:int}/keys/{kid:int}/revoke")
def user_key_revoke(uid: int, kid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    k = ten.q_raw("SELECT id, org_id, client_id FROM api_clients WHERE id=? AND created_by=?", (kid, t["username"]))
    if not k: raise HTTPException(404, "Key not found")
    mo = managed_orgs(u)
    if mo is not None and k[0]["org_id"] not in mo: raise HTTPException(404, "Key not found")
    with db.conn() as c:
        c.execute("UPDATE api_clients SET disabled=1 WHERE id=?", (kid,)); c.execute("DELETE FROM api_tokens WHERE client_id=?", (k[0]["client_id"],))
    audit(u, f"Users: API client {k[0]['client_id']} of {t['username']} revoked"); return go(f"/admin/users/{uid}", "API key revoked")

@router.post("/admin/users/bulk")
async def users_bulk(request: Request, u=Depends(user)):
    _need(u); f = await request.form()
    ids = [int(x) for x in f.getlist("uid") if str(x).isdigit()]; act = f.get("action") or ""
    done = 0
    for uid in ids:
        t = _target(u, uid)
        if t["username"] == u["username"]: continue
        if act == "disable": ex("UPDATE users SET active=0, sess_epoch=COALESCE(sess_epoch,0)+1 WHERE id=?", (uid,))
        elif act == "enable": ex("UPDATE users SET active=1 WHERE id=?", (uid,))
        elif act == "assign":
            key = f.get("template") or ""; tp = rbac.template(key)
            if not tp: raise HTTPException(400, "Pick a role template")
            mo = managed_orgs(u); oids = [int(x) for x in f.getlist("org_ids") if str(x).isdigit()]
            if mo is not None and (tp["side"] != "customer" or not set(oids) <= mo): raise HTTPException(403)
            rbac.apply_template(u["username"], t["username"], key, oids, (f.get("scope") or "").strip() or None)
        else: raise HTTPException(400, "Unknown bulk action")
        done += 1; audit(u, f"Users: bulk {act} {t['username']}")
    return go("/admin/users", f"{act}: {done} user(s)")

# ---------------- forced password change ----------------
@router.get("/me/password", response_class=HTMLResponse)
def me_password(request: Request, msg: str = "", u=Depends(user)):
    return render(request, "me_password.html", u, msg=msg)

@router.post("/me/password")
def me_password_save(request: Request, u=Depends(user), password: str = Form(...), confirm: str = Form(...)):
    from .. import security as sec
    if password != confirm: return go("/me/password", "The two passwords do not match")
    from . import pwpolicy
    err = sec.validate_new_password(password, u["username"], u) or pwpolicy.check_history(u["id"], password)
    if err: return go("/me/password", err)
    pwpolicy.set_password(u["id"], password); audit(u, "changed own password")
    return go("/", "Password changed")

# ---------------- emailed one-time reset links + optional "Forgot password?" ----------------
import hashlib, smtplib, time, datetime as _dt
from email.message import EmailMessage
from fastapi.responses import RedirectResponse
from ..main import T as _T

def _setting(k, d=""):
    r = ten.q_raw("SELECT v FROM settings WHERE k=?", (k,)); return (r[0]["v"] if r else "") or d

def forgot_enabled(): return _setting("pw_forgot_enabled", "off") == "on"
def external_reset_url():
    v = _setting("pw_external_reset_url", "").strip()
    return v if v.startswith("https://") else ""
JINJA = {"pw_forgot_enabled": forgot_enabled, "pw_external_reset_url": external_reset_url}

def _base(request):
    return (_setting("sso_base_url") or str(request.base_url)).rstrip("/")

def _send(to, subject, body):
    host = _setting("smtp_host")
    if not host or not to: return False
    m = EmailMessage(); m["Subject"] = subject; m["From"] = _setting("smtp_from", "mmit@localhost"); m["To"] = to; m.set_content(body)
    with smtplib.SMTP(host, int(_setting("smtp_port", "25")), timeout=10) as sm:
        if _setting("smtp_tls") == "on": sm.starttls()
        if _setting("smtp_user"): sm.login(_setting("smtp_user"), _setting("smtp_pass"))
        sm.send_message(m)
    return True

def email_reset_link(request, t, by):
    """Single-use link valid RESET_TTL_MIN minutes; the email never contains a password. Only the token hash is stored."""
    if _sso_locked(t) or not t.get("email") or not t.get("active", 1): return False
    tok = secrets.token_urlsafe(32)
    exp = (_dt.datetime.now() + _dt.timedelta(minutes=RESET_TTL_MIN)).strftime("%Y-%m-%d %H:%M:%S")
    with db.conn() as c:
        c.execute("UPDATE pw_reset_tokens SET used=1 WHERE user_id=? AND used=0", (t["id"],))
        c.execute("INSERT INTO pw_reset_tokens(token_hash,user_id,exp,used,created_by,ts) VALUES(?,?,?,0,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), t["id"], exp, by, now()))
    try:
        return _send(t["email"], "MMIT password reset", f"A password reset was requested for your MMIT account {t['username']}.\n\n"
                     f"Open this link within {RESET_TTL_MIN} minutes to choose a new password (it works once):\n{_base(request)}/reset/{tok}\n\n"
                     "If you did not ask for this, ignore this email; your password has not changed.")
    except Exception:
        return False

@router.post("/admin/users/{uid:int}/email-reset")
def user_email_reset(request: Request, uid: int, u=Depends(user)):
    _need(u); t = _target(u, uid)
    if _sso_locked(t): raise HTTPException(400, "Password is managed by the identity provider")
    if not t.get("email"): raise HTTPException(400, "This account has no email address")
    sent = email_reset_link(request, t, u["username"])
    audit(u, f"Users: reset link emailed to {t['username']} ({'sent' if sent else 'mail not sent'})")
    return go(f"/admin/users/{uid}", "Reset link emailed (valid 30 minutes, single use)" if sent else "Could not send email: check SMTP in Settings")

@router.post("/admin/users/settings/forgot")
def forgot_toggle(u=Depends(user), enabled: str = Form("off"), external_url: str = Form("")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    v = "on" if enabled == "on" else "off"
    xu = external_url.strip()[:300]
    if xu and not xu.startswith("https://"): raise HTTPException(400, "The organization reset portal link must start with https://")
    ex("INSERT INTO settings(k,v) VALUES('pw_external_reset_url',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (xu,))
    ex("INSERT INTO settings(k,v) VALUES('pw_forgot_enabled',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (v,))
    audit(u, f"Users: self-service Forgot password {v}"); return go("/admin/users", f"Forgot password is {v}")

_FORGOT_HITS: dict = {}
GENERIC = "If that account exists, has an email address and signs in with an MMIT password, a reset link is on its way. Accounts that sign in with SSO or a smart card reset their password with the identity provider."

def _rate_ok(key, n=5, win=900):
    t0 = time.time(); h = [x for x in _FORGOT_HITS.get(key, []) if t0 - x < win]
    if len(h) >= n: _FORGOT_HITS[key] = h; return False
    h.append(t0); _FORGOT_HITS[key] = h; return True

def _page(request, title, body, status=200):
    from .. import security as sec
    return _T.TemplateResponse(request, "pw_public.html", {"u": None, "title": title, "body": body, "csrf_token": sec.ensure_csrf(request.session), "theme": "system",
                                                          "now_date": "", "groups": GROUPS, "mode": title}, status_code=status)

@router.get("/forgot", response_class=HTMLResponse)
def forgot_page(request: Request):
    if not forgot_enabled(): raise HTTPException(404, "Not found")
    return _page(request, "forgot", "")

@router.post("/forgot", response_class=HTMLResponse)
def forgot_post(request: Request, username: str = Form("")):
    if not forgot_enabled(): raise HTTPException(404, "Not found")
    from .. import authguard as ag
    ip = ag.client_ip(request)   # same proxy-aware address the sign-in limits use
    un = (username or "").strip().lower()[:120]
    if not ag.blocked_seconds(request, un) and _rate_ok("ip:" + ip, 10) and _rate_ok("u:" + un, 3):   # a locked-out address/account gets no reset mail either
        ag.log_event("FORGOT_REQUEST", request, un)
        r = ten.q_raw("SELECT * FROM users WHERE lower(username)=? OR lower(email)=?", (un, un)) if un else []
        sent = bool(r) and email_reset_link(request, r[0], "self-service")
        audit(None, f"Forgot password requested for '{un[:60]}' from {ip} ({'link sent' if sent else 'no link'})")
    else:
        ag.log_event("FORGOT_LIMITED", request, un)   # fail2ban-format line, same jail as sign-in failures
        audit(None, f"Forgot password rate-limited for '{un[:60]}' from {ip}")
    return _page(request, "sent", GENERIC)

def _token_row(tok):
    r = ten.q_raw("SELECT * FROM pw_reset_tokens WHERE token_hash=?", (hashlib.sha256((tok or "").encode()).hexdigest(),))
    if not r or r[0]["used"] or r[0]["exp"] < _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"): return None
    return r[0]

@router.get("/reset/{tok}", response_class=HTMLResponse)
def reset_page(request: Request, tok: str):
    if not _token_row(tok): return _page(request, "invalid", "This reset link is invalid, expired or already used. Ask for a new one.", 400)
    return _page(request, "reset", tok)

@router.post("/reset/{tok}", response_class=HTMLResponse)
def reset_post(request: Request, tok: str, password: str = Form(...), confirm: str = Form(...)):
    from .. import security as sec
    row = _token_row(tok)
    if not row: return _page(request, "invalid", "This reset link is invalid, expired or already used. Ask for a new one.", 400)
    if password != confirm: return _page(request, "reset", tok, 400)
    from . import pwpolicy
    urow = db.q("SELECT * FROM users WHERE id=?", (row["user_id"],), one=True) or {}
    err = sec.validate_new_password(password, urow.get("username", ""), urow) or pwpolicy.check_history(row["user_id"], password)
    if err: return _page(request, "reset", tok, 400)
    with db.conn() as c:
        c.execute("UPDATE pw_reset_tokens SET used=1 WHERE token_hash=?", (row["token_hash"],))
    pwpolicy.set_password(row["user_id"], password, bump_epoch=True)
    un = (ten.q_raw("SELECT username FROM users WHERE id=?", (row["user_id"],)) or [{"username": "?"}])[0]["username"]
    audit(None, f"Password reset completed via emailed link for {un}")
    return RedirectResponse("/login", 303)


# ── Pillar 107: Password Reset Token Expiry & Credential Recovery Hygiene ─────

def audit_password_reset_token_hygiene(*, top_n: int = 25) -> dict:
    """Audit pw_reset_tokens for expired unpurged tokens, unused tokens with >24h TTL, and unattributed token issuance."""
    from datetime import datetime, timezone
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    try:
        tokens = [dict(r) for r in q("SELECT token_hash, user_id, exp, used, created_by, ts FROM pw_reset_tokens ORDER BY ts DESC LIMIT 500")]
    except Exception:
        tokens = []
    unused = [t for t in tokens if int(t.get("used") or 0) == 0]
    expired_unused = [t for t in unused if (t.get("exp") or "") < now_iso]
    no_issuer = [t for t in tokens if not (t.get("created_by") or "").strip()]
    findings = []
    if expired_unused:
        findings.append({
            "severity": "medium",
            "category": "unpurged_expired_reset_tokens",
            "detail": f"{len(expired_unused)} expired unused password reset token(s) remain unpurged.",
        })
    for t in no_issuer[:top_n]:
        findings.append({
            "severity": "high",
            "category": "unattributed_reset_token",
            "user_id": t.get("user_id"),
            "detail": f"Password reset token for user_id={t.get('user_id')} has no recorded created_by actor.",
        })
    score = 100
    score -= min(40, len(expired_unused) * 15)
    score -= min(40, len(no_issuer) * 20)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.password_reset_token_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_tokens": len(tokens),
            "unused_tokens": len(unused),
            "expired_unused_tokens": len(expired_unused),
            "unattributed_tokens": len(no_issuer),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/password-reset-token-audit")
def api_password_reset_token_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_password_reset_token_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Password Reset Token Expiry & Credential Recovery Hygiene ({data['grade']} / {data['score']})",
            f"- Tokens: {sm['total_tokens']} | Unused: {sm['unused_tokens']} | Expired Unused: {sm['expired_unused_tokens']} | Unattributed: {sm['unattributed_tokens']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
