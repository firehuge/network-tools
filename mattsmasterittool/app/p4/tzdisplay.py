"""Time zone shown on screens: each user can pick theirs; admins set the site default (America/Chicago unless changed).
The server clock and stored times are not changed. See app/tzlocal.py."""
from __future__ import annotations
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q, ex, conn
from ..main import user, render, audit
from ..main_p2 import go
from .. import tzlocal as TZ

router = APIRouter()

def migrate():
    with conn() as c:
        if "tz" not in {r[1] for r in c.execute("PRAGMA table_info(users)")}:
            c.execute("ALTER TABLE users ADD COLUMN tz TEXT")
    TZ.forget()

def tick(): pass

def _site():
    r = q("SELECT v FROM settings WHERE k='display_tz'", one=True)
    return (r or {}).get("v") or TZ.DEFAULT_TZ

@router.get("/me/timezone", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    return render(request, "timezone.html", u, mine=u.get("tz") or "", site=_site(), server=TZ.server_tz_name(), common=TZ.COMMON,
                  zones=TZ.all_zones(), showing=TZ.current(), label=TZ.label(), msg=msg)

@router.post("/me/timezone")
def save(tz: str = Form(""), site_tz: str = Form(""), u=Depends(user)):
    tz = tz.strip(); site_tz = site_tz.strip()
    if tz and not TZ.valid(tz): raise HTTPException(400, "Unknown time zone")
    ex("UPDATE users SET tz=? WHERE id=?", (tz or None, u["id"]))
    msg = f"Your time zone: {tz or 'site default'}"
    if site_tz:
        if not u.get("is_platform_admin"): raise HTTPException(403, "Only a global admin can change the site default")
        if not TZ.valid(site_tz): raise HTTPException(400, "Unknown time zone")
        ex("INSERT INTO settings(k,v) VALUES('display_tz',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (site_tz,))
        audit(u, f"site display time zone set to {site_tz}"); msg += f"; site default: {site_tz}"
    audit(u, f"display time zone set to {tz or 'site default'}")
    TZ.forget()
    return go("/me/timezone", msg)
