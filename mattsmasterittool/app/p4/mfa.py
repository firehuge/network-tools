"""Optional TOTP MFA for local accounts. Off by default; users opt in.

Per-tenant orgs.require_mfa defaults to 0 and is never auto-enabled for existing
orgs or accounts. When a tenant admin explicitly turns the flag on, members of
that org must enroll (or complete a TOTP challenge) before using the app.
"""
from __future__ import annotations
import io, json, secrets, hashlib
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from ..db import q, ex, checkpw, conn, now
from ..main import user, render, audit, T
from .. import security as sec

router = APIRouter()

def migrate():
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        if "totp_secret" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
        if "totp_enabled" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0")
        if "totp_recovery" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN totp_recovery TEXT")
        if "mfa_optout_ack_at" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN mfa_optout_ack_at TEXT")
        if "mfa_optout_reason" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN mfa_optout_reason TEXT")
        ocols = {r[1] for r in c.execute("PRAGMA table_info(orgs)")}
        if ocols and "require_mfa" not in ocols:
            c.execute("ALTER TABLE orgs ADD COLUMN require_mfa INTEGER DEFAULT 0")

def tenant_requires_mfa(u) -> bool:
    """True if any org the user is a member of has require_mfa=1. Default is off."""
    if not u or not u.get("username"):
        return False
    try:
        # Raw conn: membership is the filter. q() can miss the flag during login
        # (no tenant scope yet) or when an admin is in a narrowed job scope.
        with conn() as c:
            rows = c.execute(
                "SELECT o.require_mfa, COALESCE(o.data_class,'standard') FROM orgs o JOIN org_members m ON m.org_id=o.id WHERE m.username=?",
                (u["username"],),
            ).fetchall()
        return any(int(r[0] or 0) == 1 or str(r[1] or "").upper() == "FTI" for r in rows)
    except Exception:
        return False

def user_has_totp(u) -> bool:
    if not u:
        return False
    if u.get("totp_enabled") and u.get("totp_secret"):
        return True
    # login path may have a fresh users row
    return False

def user_has_second_factor(u) -> bool:
    """TOTP or at least one usable WebAuthn key (B-06 second item). Every MFA rule (profile requirement, shorter minimum length, forced enrollment) asks this."""
    if not u: return False
    if user_has_totp(u): return True
    from . import passkeys, webauthn as _wa
    uid = u.get("id")
    return bool(uid) and (passkeys.has_active(uid) or _wa.has_active(uid))

def admin_mfa_required(u) -> bool:
    """Admin > Sign-in security can require TOTP for local administrator accounts (off by default; SSO/directory accounts are the IdP's job)."""
    from .. import authguard as ag
    return bool(u) and ag.setting("sec_require_mfa_admins") == "on" and ag.is_admin_row(u) and (u.get("source") or "local") == "local"

def user_needs_mfa_enroll(u) -> bool:
    """Tenant or the administrator policy requires MFA and this account has not opted in yet. Does not flip totp_enabled."""
    if not u or user_has_totp(u): return False
    from . import pwpolicy   # B-06: a profile or organization parameter can also require MFA (break-glass and the last administrator are exempt)
    t_req = tenant_requires_mfa(u)
    p_req = pwpolicy.profile_requires_mfa(u)
    a_req = admin_mfa_required(u)
    if not (t_req or a_req or p_req): return False
    if a_req and not t_req and not p_req and u.get("mfa_optout_ack_at"):
        return False
    return not user_has_second_factor(u)   # a registered security key satisfies the requirement

def mfa_enroll_path(path: str) -> bool:
    pth = path or "/"
    return (
        pth.startswith("/settings/mfa")
        or pth.startswith("/login/mfa")
        or pth.startswith("/login/webauthn") or pth.startswith("/auth/webauthn")
        or pth.startswith("/me/security-keys")
        or pth.startswith("/me/webauthn")
        or pth in ("/logout", "/login", "/health", "/status")
    )

def _go(path, msg=""):
    from urllib.parse import quote
    return RedirectResponse(path + (f"?msg={quote(msg)}" if msg else ""), 303)

def _hash_code(code: str) -> str:
    return hashlib.sha256(code.strip().replace(" ", "").upper().encode()).hexdigest()

def _gen_recovery(n=10) -> list[str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return ["".join(secrets.choice(alphabet) for _ in range(8)) for _ in range(n)]

def verify_totp(secret: str, code: str) -> bool:
    try:
        import pyotp
    except ImportError:
        return False
    if not secret or not code:
        return False
    return bool(pyotp.TOTP(secret).verify(code.strip().replace(" ", ""), valid_window=1))

def verify_totp_once(u, code: str) -> bool:
    """Sign-in check: a valid code, never accepted twice (a code seen by a shoulder-surfer or proxy cannot be replayed within its window)."""
    import hmac, time
    try:
        import pyotp
    except ImportError:
        return False
    secret, code = u.get("totp_secret") or "", (code or "").strip().replace(" ", "")
    if not secret or not code.isdigit():
        return False
    t, now_step = pyotp.TOTP(secret), int(time.time()) // 30
    for step in (now_step, now_step - 1, now_step + 1):
        if hmac.compare_digest(t.at(step * 30), code):
            key = f"mfa_last_step:{u['id']}"
            with conn() as c:
                c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)", (key, "0"))
                won = c.execute("UPDATE settings SET v=? WHERE k=? AND CAST(v AS INTEGER) < ?", (str(step), key, step)).rowcount
            return bool(won)
    return False

def verify_recovery(u, code: str) -> bool:
    try:
        digests = json.loads(u.get("totp_recovery") or "[]")
    except Exception:
        digests = []
    h = _hash_code(code)
    if h not in digests:
        return False
    digests.remove(h)
    ex("UPDATE users SET totp_recovery=? WHERE id=?", (json.dumps(digests), u["id"]))
    return True

@router.get("/settings/mfa", response_class=HTMLResponse)
def mfa_page(request: Request, u=Depends(user)):
    migrate()
    row = q("SELECT totp_enabled, totp_secret, totp_recovery, mfa_optout_ack_at, mfa_optout_reason FROM users WHERE id=?", (u["id"],), one=True) or {}
    enabled = bool(row.get("totp_enabled") and row.get("totp_secret"))
    pending = request.session.get("mfa_setup_secret")
    recovery_once = request.session.pop("mfa_recovery_once", None)
    t_req = tenant_requires_mfa(u)
    a_req = admin_mfa_required(u)
    required = t_req or a_req
    can_optout = a_req and not t_req and not enabled
    return render(request, "mfa.html", u, enabled=enabled, pending=pending,
                  recovery_once=recovery_once, msg=request.query_params.get("msg"), required=required,
                  can_optout=can_optout, optout_at=row.get("mfa_optout_ack_at") or "", optout_reason=row.get("mfa_optout_reason") or "")

@router.post("/settings/mfa/optout")
def mfa_optout_ack(request: Request, u=Depends(user), ack: str = Form(""), reason: str = Form("")):
    migrate()
    if not admin_mfa_required(u) or tenant_requires_mfa(u):
        return _go("/settings/mfa", "MFA opt-out is only available when administrator MFA is required without a tenant mandate")
    if ack != "1":
        return _go("/settings/mfa", "Tick the risk acknowledgment box to record an MFA opt-out")
    why = (reason or "").strip()[:200]
    ex("UPDATE users SET mfa_optout_ack_at=?, mfa_optout_reason=? WHERE id=?", (now(), why, u["id"]))
    audit(u, "admin MFA opt-out acknowledged" + (f": {why}" if why else ""))
    return _go("/settings/mfa", "Administrator MFA opt-out recorded and audited. Enroll MFA whenever you are ready.")

@router.post("/settings/mfa/optout/clear")
def mfa_optout_clear(request: Request, u=Depends(user)):
    migrate()
    ex("UPDATE users SET mfa_optout_ack_at=NULL, mfa_optout_reason=NULL WHERE id=?", (u["id"],))
    audit(u, "admin MFA opt-out cleared")
    return _go("/settings/mfa", "MFA opt-out cleared")

@router.post("/settings/mfa/start")
def mfa_start(request: Request, u=Depends(user)):
    try:
        import pyotp
    except ImportError:
        return _go("/settings/mfa", "pyotp not installed")
    request.session["mfa_setup_secret"] = pyotp.random_base32()
    return _go("/settings/mfa", "Scan the QR / enter the secret, then confirm with a code")

@router.get("/settings/mfa/qr.png")
def mfa_qr(request: Request, u=Depends(user)):
    secret = request.session.get("mfa_setup_secret")
    if not secret:
        raise HTTPException(404)
    try:
        import pyotp
        uri = pyotp.TOTP(secret).provisioning_uri(name=u["username"], issuer_name="MMIT")
    except ImportError:
        raise HTTPException(500, "pyotp missing")
    try:
        import qrcode
        img = qrcode.make(uri)
        buf = io.BytesIO(); img.save(buf, format="PNG"); buf.seek(0)
        return StreamingResponse(buf, media_type="image/png")
    except Exception:
        # Fallback: no QR library — page still shows the base32 secret
        raise HTTPException(404)

@router.post("/settings/mfa/confirm")
def mfa_confirm(request: Request, u=Depends(user), code: str = Form(...)):
    secret = request.session.get("mfa_setup_secret")
    if not secret:
        return _go("/settings/mfa", "Start setup first")
    if not verify_totp(secret, code):
        return _go("/settings/mfa", "Invalid code — try again")
    codes = _gen_recovery()
    digests = [_hash_code(c) for c in codes]
    ex("UPDATE users SET totp_secret=?, totp_enabled=1, totp_recovery=? WHERE id=?",
       (secret, json.dumps(digests), u["id"]))
    request.session.pop("mfa_setup_secret", None)
    request.session["mfa_recovery_once"] = codes
    audit(u, "MFA TOTP enabled")
    return _go("/settings/mfa", "MFA enabled — save your recovery codes now (shown once)")

@router.post("/settings/mfa/disable")
def mfa_disable(request: Request, u=Depends(user), password: str = Form(...), code: str = Form("")):
    row = q("SELECT * FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not checkpw(password, row["pw_hash"]):
        return _go("/settings/mfa", "Password required to disable MFA")
    if tenant_requires_mfa(u) or admin_mfa_required(u):
        return _go("/settings/mfa", "Your organization requires MFA — disable is not available while that setting is on")
    if row.get("totp_enabled") and row.get("totp_secret"):
        if not (verify_totp(row["totp_secret"], code) or verify_recovery(row, code)):
            return _go("/settings/mfa", "Enter a valid TOTP or recovery code to disable")
    ex("UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_recovery=NULL WHERE id=?", (u["id"],))
    audit(u, "MFA TOTP disabled")
    return _go("/settings/mfa", "MFA disabled")

@router.get("/login/mfa", response_class=HTMLResponse)
def mfa_login_page(request: Request):
    from .banner import gate as _bn_gate
    _g = _bn_gate(request, "/login")
    if _g: return _g
    from .. import authguard as ag
    if not ag.mfa_pending_ok(request.session):
        return RedirectResponse("/login", 303)
    return _mfa_page(request, None, 200)

def _mfa_page(request, msg, status):
    from . import passkeys
    try: csrf = sec.ensure_csrf(request.session)
    except Exception: csrf = ""
    u = q("SELECT * FROM users WHERE id=?", (request.session.get("mfa_uid"),), one=True) or {}
    return T.TemplateResponse(request, "login_mfa.html", {"error": msg, "theme": request.cookies.get("theme", "system"), "csrf_token": csrf,
                              "has_totp": user_has_totp(u), "has_key": bool(u.get("id")) and passkeys.has_active(u["id"])}, status_code=status)

@router.post("/login/mfa")
def mfa_login_post(request: Request, code: str = Form(...)):
    from .banner import needs_ack as _bn_needs
    if _bn_needs(request): return RedirectResponse("/login", 303)
    from .. import authguard as ag
    uid = request.session.get("mfa_uid")
    if not uid or not ag.mfa_pending_ok(request.session):
        request.session.pop("mfa_uid", None); request.session.pop("mfa_ts", None)
        return RedirectResponse("/login", 303)
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u or not user_has_second_factor(u):
        request.session.pop("mfa_uid", None)
        return RedirectResponse("/login", 303)
    if not user_has_totp(u):   # key-only account: no code to check, use the key
        return _mfa_page(request, "Use your security key", 400)
    wait = ag.blocked_seconds(request, u["username"])
    if wait:   # same lockout as the password step: a stolen password must not buy unlimited code guesses
        ag.log_event("LOGIN_LOCKED", request, u["username"], step="mfa")
        r = _mfa_page(request, "Too many failed attempts. Try again later.", 429)
        r.headers["Retry-After"] = str(wait)
        return r
    if not (verify_totp_once(u, code) or verify_recovery(u, code)):
        ag.register_failure(request, u["username"], "mfa_bad_code")
        return _mfa_page(request, "Invalid code", 401)
    from . import sessions as _ss_lim
    _rej, _lim = _ss_lim.would_reject(u["id"], u)
    if _rej:
        ag.log_event("LOGIN_REJECTED_LIMIT", request, u["username"], limit=_lim)
        audit(u, f"session rejected: concurrent-session limit ({_lim}) reached for {u['username']} (policy=reject)")
        return _mfa_page(request, "Maximum concurrent sessions reached for this account. Sign out of another session first.", 403)
    return RedirectResponse(finish_login(request, u, "totp"), 303)

def finish_login(request, u, how="totp", json_ok=False) -> str:
    """Second factor accepted (code, recovery code or security key): fresh session, registry, audit. Returns where to go next."""
    from .. import authguard as ag
    ag.register_success(request, u["username"])
    ag.new_session(request, uid=u["id"])
    from ..main import bind_session; bind_session(request, u["id"])
    sec.touch_session(request.session)
    ag.log_event("LOGIN_OK", request, u["username"], mfa="yes" if how == "totp" else "webauthn")
    audit(u, "login (mfa)" if how == "totp" else f"login (mfa, {how})")
    try:
        from .banner import record_login; record_login(request, u, "password+mfa")
    except Exception:
        pass
    return "/"


def audit_mfa_passkey_session_assurance(
    max_session_hours: int = 24,
) -> dict:
    """NIST SP 800-63B AAL2/AAL3, NIST SP 800-53 IA-2(1)/IA-2(6)/AC-12, EO 14028 & CMMC IA.L2-3.5.3 MFA, FIDO2 Passkey & Session Assurance Auditor."""
    import time as _time
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    now_ts = _time.time()
    max_session_hours = max(1, min(int(max_session_hours or 24), 720))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    users = _safe_rows(
        "SELECT id, username, COALESCE(platform_admin, 0) AS platform_admin, "
        "COALESCE(totp_enabled, 0) AS totp_enabled FROM users ORDER BY id"
    )
    passkeys = _safe_rows("SELECT user_id FROM webauthn_creds")
    orgs = _safe_rows("SELECT id, name, COALESCE(require_mfa, 0) AS require_mfa FROM orgs ORDER BY id")
    sessions = _safe_rows("SELECT sid, uid, created, last_seen, locked_at FROM user_sessions")

    passkey_uids = {int(r["user_id"]) for r in passkeys if r.get("user_id") is not None}

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. User MFA & FIDO2 Phishing-Resistant Passkey Enrollment (IA-2(1), IA-2(6), EO 14028)
    priv_no_mfa = 0
    priv_no_passkey = 0
    users_no_mfa = 0
    for u in users:
        uid = int(u["id"])
        uname = str(u.get("username") or f"uid-{uid}")
        is_priv = int(u.get("platform_admin") or 0) == 1
        has_totp = int(u.get("totp_enabled") or 0) == 1
        has_pk = uid in passkey_uids
        if is_priv:
            if not has_totp and not has_pk:
                priv_no_mfa += 1
                _add(
                    "critical",
                    "NIST IA-2(1) / CMMC 3.5.3",
                    "MFA_PRIVILEGED_NO_MFA",
                    f"user:{uname}",
                    f"Privileged platform_admin '{uname}' has neither TOTP MFA nor a FIDO2 passkey enrolled.",
                    "Enroll a FIDO2 hardware security key or WebAuthn passkey immediately for all privileged accounts.",
                )
            elif not has_pk:
                priv_no_passkey += 1
                _add(
                    "medium",
                    "EO 14028 / NIST 800-63B AAL3",
                    "MFA_PRIVILEGED_NO_PASSKEY",
                    f"user:{uname}",
                    f"Privileged platform_admin '{uname}' relies on TOTP without a phishing-resistant FIDO2 passkey.",
                    "Register a WebAuthn/FIDO2 passkey to meet AAL3 phishing-resistant MFA requirements.",
                )
        else:
            if not has_totp and not has_pk:
                users_no_mfa += 1
                _add(
                    "high",
                    "NIST IA-2(1) / SOC 2 CC6.1",
                    "MFA_USER_UNENROLLED",
                    f"user:{uname}",
                    f"User '{uname}' has no MFA factor enrolled (TOTP or passkey).",
                    "Require MFA enrollment at next sign-in or enforce tenant-level require_mfa.",
                )

    # 2. Tenant Organization Mandatory MFA Policy (IA-2(1))
    orgs_mfa_off = 0
    for o in orgs:
        if int(o.get("require_mfa") or 0) == 0:
            orgs_mfa_off += 1
            _add(
                "medium",
                "NIST IA-2(1) / AC-2",
                "MFA_ORG_POLICY_DISABLED",
                f"org-{o['id']}:{o.get('name') or 'org'}",
                f"Tenant organization '{o.get('name')}' does not enforce mandatory MFA (require_mfa=0).",
                "Enable require_mfa on the organization to guarantee 100% member MFA compliance.",
            )

    # 3. Active Session Lifetime Hygiene (AC-12)
    stale_sessions = 0
    for s in sessions:
        if s.get("locked_at"):
            continue
        created = float(s.get("created") or 0.0)
        if created > 0:
            age_h = (now_ts - created) / 3600.0
            if age_h > max_session_hours:
                stale_sessions += 1
                _add(
                    "high",
                    "NIST AC-12 / 800-63B",
                    "SESSION_EXCEEDS_MAX_LIFETIME",
                    f"session:uid-{s.get('uid')}",
                    f"Active unlocked session for uid {s.get('uid')} is {round(age_h, 1)}h old (max {max_session_hours}h).",
                    "Revoke long-lived session and enforce bounded re-authentication intervals.",
                )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-63B AAL2 / AAL3 (Phishing-Resistant MFA)",
            "NIST SP 800-53 IA-2(1) / IA-2(6) / AC-12",
            "EO 14028 & CMMC 2.0 IA.L2-3.5.3",
        ],
        "thresholds": {
            "max_session_hours": max_session_hours,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "users_total": len(users),
            "passkey_enrolled_users": len(passkey_uids),
            "priv_no_mfa": priv_no_mfa,
            "priv_no_passkey": priv_no_passkey,
            "users_no_mfa": users_no_mfa,
            "orgs_total": len(orgs),
            "orgs_mfa_off": orgs_mfa_off,
            "sessions_total": len(sessions),
            "stale_sessions": stale_sessions,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _mfa_passkey_session_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# MFA, FIDO2 Passkey & Session Assurance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Users & FIDO2 Passkeys:** {s['users_total']} users ({s['passkey_enrolled_users']} with passkey, {s['priv_no_mfa']} priv without MFA, {s['priv_no_passkey']} priv without passkey, {s['users_no_mfa']} standard users without MFA)",
        f"- **Tenant MFA Policy:** {s['orgs_mfa_off']}/{s['orgs_total']} orgs without mandatory MFA",
        f"- **Sessions:** {s['stale_sessions']}/{s['sessions_total']} active sessions exceeding max lifetime",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IA-2(1) / AAL3 | CLEAN | identity | Zero MFA, FIDO2 passkey, or session-lifetime assurance findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/mfa-passkey-session-audit")
def api_mfa_passkey_session_audit(
    request: Request,
    max_session_hours: int = 24,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_mfa_passkey_session_assurance(max_session_hours=max_session_hours)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_mfa_passkey_session_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
