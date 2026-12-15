"""Linux OpenSCAP results per profile (LS-06): latest result of every profile scanned on an asset, per-profile history and the combined failing-rule view.
Read-only pages; nothing here changes evidence tables or the sign-off route."""
from __future__ import annotations
import os
from fastapi import APIRouter, Request, Depends, HTTPException, Form, File, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from ..db import q
from ..main import user, require, render, audit
from .. import security as sec
from ..compliance import linux_scans as ls, ssg_refresh as sr

router = APIRouter()
SCHEMA = ls.SCHEMA + sr.SCHEMA
tick = sr.tick   # LS-10: drop-folder check (daily) and the optional online refresh
ROLES = ("ISSO", "Server", "Network", "Admin")

@router.get("/linux-scans")
def page(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    asset = q("SELECT id,name FROM assets WHERE id=?", (asset_id,), one=True) if asset_id else None
    return render(request, "linux_scans.html", u, rows=ls.profile_rows(asset_id or None), asset=asset, asset_id=asset_id, msg=msg,
                  combined=ls.combined(asset_id) if asset else [], hist=ls.history(asset_id) if asset else [], arts=ls.artifacts(asset_id or None, 40),
                  ssg=sr.inventory(), ssg_log=sr.log_rows(), ssg_online=sr.online_enabled(), ssg_days=sr.refresh_days(), drop_dir=sr.DROP_DIR, is_admin=bool(u.get('is_platform_admin') or u.get('is_admin')))

@router.get("/linux-scans/artifact/{aid}")
def artifact(aid: int, u=Depends(user)):
    """Raw XCCDF results / HTML report of one scan, as a download (never rendered inline: the report embeds host-derived text)."""
    require(u, *ROLES); r = ls.artifact(aid)
    if not r: raise HTTPException(404, "No such scan artifact")
    return FileResponse(r["path"], media_type="application/xml" if r["kind"] == "xccdf" else "text/html", filename=r["fname"], content_disposition_type="attachment")

def _back(msg): return RedirectResponse("/linux-scans?msg=" + msg.replace(" ", "+")[:200] + "#ssg", 303)

@router.post("/linux-scans/content/import")
async def content_import(u=Depends(user), file: UploadFile = File(...), sha256: str = Form("")):
    """Offline content bundle: scap-security-guide-*.zip (ComplianceAsCode release) or one ssg-<product>-ds.xml. Optional expected SHA-256."""
    require(u, "Admin"); data = await sec.read_upload_limited(file, max_bytes=512 * 1024 * 1024); fn = os.path.basename(file.filename or "upload")
    try: r = sr.import_bundle(data, fn, u["username"], sha256, "upload")
    except ValueError as e:
        audit(u, f"SSG content import rejected: {fn}"); return _back(f"Import rejected: {e}")
    audit(u, f"imported SSG content {fn} (SSG {r['version']}, {len(r['files'])} datastreams, sha256 {r['sha256'][:12]})")
    return _back(f"Imported {len(r['files'])} datastream(s), SSG {r['version']}")

@router.post("/linux-scans/content/check")
def content_check(u=Depends(user)):
    require(u, "Admin"); res = sr.scan_drop_dir(u["username"]); audit(u, f"SSG drop folder checked ({len(res)} bundle(s))")
    return _back("; ".join(f"{f}: {m}" for f, m in res) or "Nothing to import in the drop folder")

@router.post("/linux-scans/content/online")
def content_online(u=Depends(user)):
    require(u, "Admin")
    if not sr.online_enabled(): return _back("Online refresh is off - enable it first")
    try: r = sr.online_refresh(u["username"])
    except Exception as e: return _back(f"Online refresh failed: {type(e).__name__}")
    audit(u, "SSG online refresh run"); return _back(f"Online refresh: SSG {r.get('version', '?')} {r.get('note', '')}")

@router.post("/linux-scans/content/settings")
def content_settings(u=Depends(user), online: str = Form(""), days: int = Form(7)):
    require(u, "Admin"); sr.set_setting("ssg_refresh_online", "1" if online else "0"); sr.set_setting("ssg_refresh_days", str(max(1, min(90, days))))
    audit(u, f"SSG online refresh {'enabled' if online else 'disabled'} (every {max(1, min(90, days))} days)"); return _back("Saved")
