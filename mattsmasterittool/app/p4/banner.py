"""Sign-in consent banner for MMIT itself (NIST SP 800-53 AC-8, ASD STIG use notification). Backlog B-03.

Global administrators choose: off, the standard DoD notice, the DoW variant, or their own text. When on, the banner is shown BEFORE any
authentication: the local login form, the MFA step, and the SSO entry points (OIDC, SAML, CAC) are withheld until the visitor explicitly
acknowledges it. The acknowledgement is bound to the banner's text (changing the text asks again) and kept in the signed session cookie.
When a sign-in then succeeds, it is written to the audit log with the user, the time and the source IP. An optional setting shows the banner
again after sign-in (once per session); that acknowledgement is audited the same way.

Not the same thing as the login banner MMIT checks or pushes on network devices (hardening pages): that is a device setting.
No unauthenticated API returns the banner text (no spec asks for it)."""
from __future__ import annotations
import hashlib, time
from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import RedirectResponse, HTMLResponse
from ..db import q, ex, now
from .. import authguard as ag

router = APIRouter()

MODES = {"off": "Off", "dod": "Standard DoD notice", "dow": "Standard DoW notice", "custom": "Custom text"}
MAX_LEN = 8000
NEUTRAL = "This system is for authorized users only. Activity may be monitored and recorded. By continuing you agree to the organization's acceptable-use rules."

_BODY = """You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.

By using this IS (which includes any device attached to this IS), you consent to the following conditions:

-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.

-At any time, the USG may inspect and seize data stored on this IS.

-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.

-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.

-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."""

def federal_text(dept: str) -> str:
    return f"Standard Mandatory {dept} Notice and Consent\n\n" + _BODY

PRESETS = {"dod": federal_text("DoD"), "dow": federal_text("DoW")}

def _get(k, d=""):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True)
    return r["v"] if r and r["v"] is not None else d

def _set(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

def config():
    mode = _get("signin_banner_mode", "off")
    if mode not in MODES: mode = "off"
    custom = _get("signin_banner_custom", "")
    text = PRESETS.get(mode) or (custom if mode == "custom" else "")
    if mode == "custom" and not text.strip(): mode = "off"
    return {"mode": mode, "text": text, "custom": custom, "enabled": mode != "off" and bool(text.strip()),
            "after": _get("signin_banner_after_login", "off") == "on", "version": hashlib.sha256((mode + "\n" + text).encode()).hexdigest()[:16],
            "title": ("Standard Mandatory DoD Notice and Consent" if mode == "dod" else "Standard Mandatory DoW Notice and Consent" if mode == "dow" else "Notice and consent")}

def set_enabled(on):
    """Profile hook (B-05 login_banner_enabled). On: keep the current mode, or fall back to a neutral custom notice when it is off. Off: mode off (text is kept)."""
    if not on: _set("signin_banner_mode", "off"); return
    if config()["enabled"]: return
    if not _get("signin_banner_custom", "").strip(): _set("signin_banner_custom", NEUTRAL)
    _set("signin_banner_mode", "custom")

def _acked(request, key, cfg) -> bool:
    try: return request.session.get(key) == cfg["version"]
    except Exception: return False

def needs_ack(request) -> bool:
    """True when the banner is on and this browser has not acknowledged the current text (before authentication)."""
    cfg = config()
    return cfg["enabled"] and not _acked(request, "banner_ack", cfg)

def _safe_next(n: str) -> str:
    n = (n or "").strip()
    return n if n.startswith("/") and not n.startswith("//") and "\\" not in n and not n.startswith("/banner") else "/login"

def _ip(request): return ag.client_ip(request)

def record_login(request, u, how="password"):
    """Called after a successful sign-in (local, MFA, SSO): tie the pre-authentication acknowledgement to the signed-in user."""
    try:
        cfg = config()
        if cfg["enabled"] and _acked(request, "banner_ack", cfg) and u:
            ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), u["username"],
               f"sign-in banner acknowledged before sign-in ({MODES[cfg['mode']]}, text {cfg['version']}, via {how}, source {_ip(request)})"))
    except Exception:
        pass

def _page(request, cfg, nxt, after=False, error=""):
    from ..main import T, sec
    try: csrf = sec.ensure_csrf(request.session)
    except Exception: csrf = ""
    return T.TemplateResponse(request, "banner.html", {"cfg": cfg, "text": cfg["text"], "next": nxt, "after": after, "csrf_token": csrf, "error": error,
                                                        "theme": request.cookies.get("theme", "system")}, status_code=200)

# ---------------- pre-authentication ----------------
@router.get("/banner", response_class=HTMLResponse)
def banner_page(request: Request, next: str = "/login"):
    cfg = config(); nxt = _safe_next(next)
    if not cfg["enabled"] or not needs_ack(request): return RedirectResponse(nxt, 303)
    return _page(request, cfg, nxt)

@router.post("/banner/ack")
def banner_ack(request: Request, next: str = Form("/login"), agree: str = Form("")):
    cfg = config(); nxt = _safe_next(next)
    if not cfg["enabled"]: return RedirectResponse(nxt, 303)
    if agree != "1": return _page(request, cfg, nxt, error="Tick the box to confirm you have read and accept the notice.")
    request.session["banner_ack"] = cfg["version"]
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "(not signed in)", f"sign-in banner acknowledged before authentication ({MODES[cfg['mode']]}, text {cfg['version']}, source {_ip(request)})"))
    return RedirectResponse(nxt, 303)

def gate(request: Request, nxt: str):
    """Redirect to the banner when it must be acknowledged first, else None."""
    if needs_ack(request):
        from urllib.parse import quote
        return RedirectResponse("/banner?next=" + quote(_safe_next(nxt), safe="/?=&"), 303)
    return None

# ---------------- after sign-in (optional) ----------------
def needs_post_ack(request, path) -> bool:
    cfg = config()
    if not cfg["enabled"] or not request.session.get("uid"): return False
    # always required when the sign-in did not pass the pre-authentication banner (for example an identity-provider initiated SSO sign-in);
    # otherwise only when the administrator turned on "show again after sign-in"
    if not cfg["after"] and _acked(request, "banner_ack", cfg): return False
    if any(path == p or path.startswith(p + "/") for p in ("/banner", "/logout", "/login", "/static", "/theme", "/health", "/status")): return False
    return not _acked(request, "banner_post_ack", cfg)

@router.get("/banner/after", response_class=HTMLResponse)
def banner_after(request: Request, next: str = "/"):
    if not request.session.get("uid"): return RedirectResponse("/login", 303)
    cfg = config(); nxt = _safe_next(next) if next != "/login" else "/"
    if nxt == "/login": nxt = "/"
    if not cfg["enabled"] or _acked(request, "banner_post_ack", cfg) or (not cfg["after"] and _acked(request, "banner_ack", cfg)): return RedirectResponse(nxt, 303)
    return _page(request, cfg, nxt, after=True)

@router.post("/banner/after/ack")
def banner_after_ack(request: Request, next: str = Form("/"), agree: str = Form("")):
    uid = request.session.get("uid")
    if not uid: return RedirectResponse("/login", 303)
    cfg = config(); nxt = next if next.startswith("/") and not next.startswith("//") and not next.startswith("/banner") else "/"
    if not cfg["enabled"]: return RedirectResponse(nxt, 303)
    if agree != "1": return _page(request, cfg, nxt, after=True, error="Tick the box to confirm you have read and accept the notice.")
    u = q("SELECT username FROM users WHERE id=?", (uid,), one=True)
    request.session["banner_post_ack"] = cfg["version"]
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), (u or {}).get("username", "?"), f"sign-in banner acknowledged after sign-in ({MODES[cfg['mode']]}, text {cfg['version']}, source {_ip(request)})"))
    return RedirectResponse(nxt, 303)

# ---------------- settings (global administrator) ----------------
def _admin(u):
    from . import tenancy as _ten
    _ten.require_platform(u)

@router.post("/settings/security/banner")
async def banner_save(request: Request, u=Depends(__import__("app.main", fromlist=["user"]).user)):
    from ..main import audit
    from urllib.parse import quote
    _admin(u)
    f = await request.form()
    mode = (f.get("signin_banner_mode") or "off").strip()
    custom = (f.get("signin_banner_custom") or "").replace("\r\n", "\n").strip()
    go = lambda m: RedirectResponse("/settings/security?msg=" + quote(m) + "#banner", 303)
    if mode not in MODES: return go("Pick a banner option")
    if len(custom) > MAX_LEN: return go(f"Custom text is too long (maximum {MAX_LEN} characters)")
    if mode == "custom" and not custom: return go("Enter the custom banner text, or pick another option")
    _set("signin_banner_mode", mode); _set("signin_banner_custom", custom)
    _set("signin_banner_after_login", "on" if f.get("signin_banner_after_login") else "off")
    audit(u, f"sign-in banner settings saved: {MODES[mode]}, show again after sign-in {'on' if f.get('signin_banner_after_login') else 'off'}")
    return go("Sign-in banner saved")
