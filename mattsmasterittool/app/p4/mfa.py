"""Optional TOTP MFA for local accounts. Off by default; users opt in.

Per-tenant orgs.require_mfa defaults to 0 and is never auto-enabled for existing
orgs or accounts. When a tenant admin explicitly turns the flag on, members of
that org must enroll (or complete a TOTP challenge) before using the app.
"""
from __future__ import annotations
import io, json, secrets, hashlib
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from ..db import q, ex, checkpw, conn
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
                "SELECT o.require_mfa FROM orgs o JOIN org_members m ON m.org_id=o.id WHERE m.username=?",
                (u["username"],),
            ).fetchall()
        return any(int(r[0] or 0) == 1 for r in rows)
    except Exception:
        return False

def user_has_totp(u) -> bool:
    if not u:
        return False
    if u.get("totp_enabled") and u.get("totp_secret"):
        return True
    # login path may have a fresh users row
    return False

def user_needs_mfa_enroll(u) -> bool:
    """Tenant requires MFA and this account has not opted in yet. Does not flip totp_enabled."""
    return bool(u) and tenant_requires_mfa(u) and not user_has_totp(u)

def mfa_enroll_path(path: str) -> bool:
    pth = path or "/"
    return (
        pth.startswith("/settings/mfa")
        or pth.startswith("/login/mfa")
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
    row = q("SELECT totp_enabled, totp_secret, totp_recovery FROM users WHERE id=?", (u["id"],), one=True) or {}
    enabled = bool(row.get("totp_enabled") and row.get("totp_secret"))
    pending = request.session.get("mfa_setup_secret")
    recovery_once = request.session.pop("mfa_recovery_once", None)
    required = tenant_requires_mfa(u)
    return render(request, "mfa.html", u, enabled=enabled, pending=pending,
                  recovery_once=recovery_once, msg=request.query_params.get("msg"), required=required)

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
    if tenant_requires_mfa(u):
        return _go("/settings/mfa", "Your organization requires MFA — disable is not available while that setting is on")
    if row.get("totp_enabled") and row.get("totp_secret"):
        if not (verify_totp(row["totp_secret"], code) or verify_recovery(row, code)):
            return _go("/settings/mfa", "Enter a valid TOTP or recovery code to disable")
    ex("UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_recovery=NULL WHERE id=?", (u["id"],))
    audit(u, "MFA TOTP disabled")
    return _go("/settings/mfa", "MFA disabled")

@router.get("/login/mfa", response_class=HTMLResponse)
def mfa_login_page(request: Request):
    if not request.session.get("mfa_uid"):
        return RedirectResponse("/login", 303)
    try: csrf = sec.ensure_csrf(request.session)
    except Exception: csrf = ""
    return T.TemplateResponse(request, "login_mfa.html",
                              {"error": None, "theme": request.cookies.get("theme", "system"), "csrf_token": csrf})

@router.post("/login/mfa")
def mfa_login_post(request: Request, code: str = Form(...)):
    uid = request.session.get("mfa_uid")
    if not uid:
        return RedirectResponse("/login", 303)
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u or not u.get("totp_enabled"):
        request.session.pop("mfa_uid", None)
        return RedirectResponse("/login", 303)
    ok = verify_totp(u.get("totp_secret") or "", code) or verify_recovery(u, code)
    if not ok:
        try: csrf = sec.ensure_csrf(request.session)
        except Exception: csrf = ""
        return T.TemplateResponse(request, "login_mfa.html",
                                  {"error": "Invalid code", "theme": request.cookies.get("theme", "system"),
                                   "csrf_token": csrf}, status_code=401)
    request.session.pop("mfa_uid", None)
    request.session["uid"] = u["id"]
    sec.touch_session(request.session)
    audit(u, "login (mfa)")
    return RedirectResponse("/", 303)
