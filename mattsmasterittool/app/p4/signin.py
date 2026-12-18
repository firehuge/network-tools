"""Admin > Sign-in security: lockouts and unlock, admin network allowlist, session limits, MFA for administrators, recent sign-in activity.

Global (platform administrator) settings. Every change is CSRF-protected (global middleware), needs a platform admin, and is audit-logged.
Settings keys live in the settings table with the sec_ prefix (read by app/authguard.py)."""
from __future__ import annotations
import datetime as dt
from fastapi import APIRouter, Request, Depends
from fastapi.responses import RedirectResponse
from ..db import ex
from ..main import user, render, audit
from .. import authguard as ag
from . import tenancy as _ten

router = APIRouter()

def _go(msg: str = ""):
    from urllib.parse import quote
    return RedirectResponse("/settings/security" + (f"?msg={quote(msg)}" if msg else ""), 303)

def _fmt(ts) -> str:
    return dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")

def _setset(k: str, v: str) -> None:
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

INT_FIELDS = [  # (key, label, min, max)
    ("sec_lock_threshold_account", "Failed sign-ins per account before lockout (any address)", 3, 100),
    ("sec_lock_threshold_address", "Failed sign-ins per address before lockout (any account)", 5, 500),
    ("sec_lock_threshold_pair", "Failed sign-ins per address and account before lockout", 3, 50),
    ("sec_lock_max_minutes", "Longest lockout (minutes)", 1, 1440),
    ("sec_session_idle_minutes", "Sign out after idle (minutes)", 5, 1440),
    ("sec_session_absolute_hours", "Longest session (hours)", 1, 72),
]

@router.get("/settings/security")
def page(request: Request, u=Depends(user)):
    _ten.require_platform(u)
    cfg = {k: ag.setting(k) for k, *_ in INT_FIELDS}
    cfg["sec_admin_ip_allowlist"] = ag.setting("sec_admin_ip_allowlist")
    cfg["sec_require_mfa_admins"] = ag.setting("sec_require_mfa_admins")
    locks = [dict(l, until_s=_fmt(l["until"]), left_min=max(1, l["seconds_left"] // 60)) for l in ag.list_locks()]
    events = [dict(e, ts_s=_fmt(e["ts"])) for e in ag.recent_events(100)]
    from . import banner as _bn, profiles as _pf, atrest as _ar, oidc as _oidc, webauthn as _wa
    return render(request, "signin_security.html", u, atrest=_ar.assess(include_host_details=True), ent_oidc=_oidc.ui_context(request), webauthn_cfg=_wa.ui_context(request), mtls_users=_oidc.list_mtls_users(), gov={k: _pf.governed(k) for k, *_ in INT_FIELDS if _pf.governed(k)}, bn=_bn.config(), bn_modes=_bn.MODES, bn_presets=_bn.PRESETS, bn_neutral=_bn.NEUTRAL, cfg=cfg, int_fields=INT_FIELDS, locks=locks, events=events, summary=ag.summary(24),
                  my_ip=ag.client_ip(request), msg=request.query_params.get("msg", ""))

@router.post("/settings/security")
async def save(request: Request, u=Depends(user)):
    _ten.require_platform(u)
    f = await request.form()
    vals = {}
    for k, label, lo, hi in INT_FIELDS:
        raw = (f.get(k) or "").strip()
        try:
            n = int(raw)
        except ValueError:
            return _go(f"{label}: enter a whole number")
        if not lo <= n <= hi:
            return _go(f"{label}: must be between {lo} and {hi}")
        vals[k] = str(n)
    allow = (f.get("sec_admin_ip_allowlist") or "").strip()
    nets, bad = ag.parse_allowlist(allow)
    if bad:
        return _go("Not an address or range: " + ", ".join(bad[:5]))
    if nets and not ag.ip_in(ag.client_ip(request), nets):
        return _go(f"Not saved: your own address ({ag.client_ip(request)}) is not in the list, which would lock you out. Add it first.")
    for k, v in vals.items():
        _setset(k, v)
    _setset("sec_admin_ip_allowlist", ", ".join(str(n) for n in nets))
    _setset("sec_require_mfa_admins", "on" if f.get("sec_require_mfa_admins") else "off")
    ag.flush_cache()
    try:
        from . import profiles; [profiles.note_change(k) for k in ("sec_session_idle_minutes",)]
    except Exception: pass
    audit(u, f"sign-in security settings saved (admin allowlist {'on' if nets else 'off'}, admin MFA {'required' if f.get('sec_require_mfa_admins') else 'optional'})")
    return _go("Saved")

@router.post("/settings/security/unlock")
async def unlock(request: Request, u=Depends(user)):
    _ten.require_platform(u)
    f = await request.form()
    scope, key = (f.get("scope") or ""), (f.get("key") or "")
    if scope not in ("pair", "account", "address") or not key:
        return _go("Nothing to unlock")
    if ag.unlock(scope, key, u["username"]):
        audit(u, f"sign-in lock cleared ({scope}: {key})")
        return _go("Unlocked")
    return _go("That lock had already ended")

def tick(): pass
JINJA = {}
