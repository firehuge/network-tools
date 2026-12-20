"""Admin UI component gallery and light/dark visual regression showcase."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from ..main import render, user

router = APIRouter()
SCHEMA = ""
PAGE = "/admin/ui-gallery"

GALLERY_KPIS = [
    {"label": "Monitored assets", "value": "142", "detail": "99.3% reachable", "tone": "ok"},
    {"label": "Open advisories", "value": "7", "detail": "3 scheduled for window", "tone": "warn"},
    {"label": "Critical alerts", "value": "2", "detail": "Acknowledged by ops", "tone": "bad"},
    {"label": "Pending reviews", "value": "14", "detail": "Normal weekly queue", "tone": "neu"},
]

GALLERY_ROWS = [
    {"name": "edge-fw-01", "role": "Firewall", "status": "Healthy", "tone": "ok", "compliance": 96, "owner": "Network"},
    {"name": "core-sw-02", "role": "Switch", "status": "Drift warning", "tone": "warn", "compliance": 84, "owner": "Network"},
    {"name": "app-srv-04", "role": "Linux host", "status": "Patch overdue", "tone": "bad", "compliance": 68, "owner": "Server"},
    {"name": "db-rep-01", "role": "Database", "status": "Maintenance", "tone": "info", "compliance": 92, "owner": "Server"},
]

GALLERY_CHART = [
    {"label": "Healthy", "count": 96, "cls": "gal-bar-ok", "x": 20, "y": 24, "h": 96},
    {"label": "Warning", "count": 48, "cls": "gal-bar-warn", "x": 95, "y": 72, "h": 48},
    {"label": "Critical", "count": 20, "cls": "gal-bar-bad", "x": 170, "y": 100, "h": 20},
    {"label": "Info", "count": 64, "cls": "gal-bar-info", "x": 245, "y": 56, "h": 64},
]

GALLERY_TOKENS = [
    ("--bg", "Page canvas background"),
    ("--card", "Card & panel surface"),
    ("--ink", "Primary body text"),
    ("--muted", "Secondary / muted text"),
    ("--line", "Subtle structural border"),
    ("--inb", "Form control border"),
    ("--acc", "Primary accent & link"),
    ("--btn-bg", "Primary button fill"),
    ("--ok-fg", "Success semantic foreground"),
    ("--warn-fg", "Warning semantic foreground"),
    ("--bad-fg", "Error / critical foreground"),
    ("--info-fg", "Informational foreground"),
]


def _require_platform_admin(u: dict) -> None:
    if not u.get("is_platform_admin"):
        raise HTTPException(403, "Global administrators only")


@router.get(PAGE, response_class=HTMLResponse)
def ui_gallery_page(request: Request, u=Depends(user)):
    _require_platform_admin(u)
    return render(
        request,
        "ui_gallery.html",
        u,
        kpis=GALLERY_KPIS,
        rows=GALLERY_ROWS,
        chart=GALLERY_CHART,
        tokens=GALLERY_TOKENS,
    )
