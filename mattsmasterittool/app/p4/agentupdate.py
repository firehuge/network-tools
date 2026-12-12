"""Click-only agent self-update (0.34.0).

Admins click **Update agent** (one agent) or **Update all outdated** on /monitoring/agents. That only queues an agent_update job in the
existing outbound-443 pull queue (patch_jobs); nothing is ever queued automatically, at startup or on a schedule. On its next check-in the
agent receives the job with target_version, sha256, size and the download path, fetches the script from /api/agent/script/<py|windows>
with its own agent key, refuses on any SHA-256 / version / syntax mismatch (the running script stays untouched), keeps a
.bak-<old version> copy, replaces itself atomically and reports Done. Agents older than 2.4.0 have no handler: the page says
"Re-run installer once to enable 1-click remote updates" and offers no button for them."""
from fastapi import APIRouter, Request, Depends, HTTPException, Header
from fastapi.responses import Response, JSONResponse
from ..db import q
from ..main import user, require, audit
from ..main_p2 import go
from .. import agents as ag

router = APIRouter()
SCRIPT_PLATFORMS = {"py": "ubuntu", "windows": "windows"}   # download name -> an agent platform that uses that script


def _agent_key(x_agent_token, authorization):
    if x_agent_token: return x_agent_token.strip()
    if authorization and authorization.lower().startswith("bearer "): return authorization[7:].strip()
    return ""


def _script(plat, request, x_agent_token, authorization):
    if plat not in SCRIPT_PLATFORMS: raise HTTPException(404)
    g, aid = ag.auth(_agent_key(x_agent_token, authorization), request.client.host if request.client else None, None)
    if not aid: raise HTTPException(401, "bad or revoked agent key")
    f, data, sha = ag.script_for(SCRIPT_PLATFORMS[plat])
    return f, data, sha


@router.get("/api/agent/script/{plat}")
def agent_script(plat: str, request: Request, x_agent_token: str = Header(""), authorization: str = Header("")):
    """Latest agent script for an enrolled agent (agent key required) with its SHA-256 in X-MMIT-SHA256."""
    f, data, sha = _script(plat, request, x_agent_token, authorization)
    return Response(content=data, media_type="application/octet-stream",
                    headers={"X-MMIT-SHA256": sha, "X-MMIT-Agent-Version": ag.script_version(data), "Content-Disposition": f"attachment; filename={f}",
                             "Cache-Control": "no-store"})


@router.get("/api/agent/script/{plat}/manifest")
def agent_script_manifest(plat: str, request: Request, x_agent_token: str = Header(""), authorization: str = Header("")):
    f, data, sha = _script(plat, request, x_agent_token, authorization)
    return JSONResponse({"file": f, "version": ag.script_version(data), "sha256": sha, "size": len(data), "path": f"/api/agent/script/{plat}"},
                        headers={"Cache-Control": "no-store"})


def pending_assets():
    return {r["asset_id"] for r in q("SELECT asset_id FROM patch_jobs WHERE kind='agent_update' AND status IN ('Queued','Sent')")}


def annotate(rows):
    """Adds upd_state / upd_label / upd_hint to each /monitoring/agents row."""
    pend = pending_assets()
    for g in rows:
        g["upd_state"], g["upd_label"], g["upd_hint"] = ag.update_state(g, pending=g.get("asset_id") in pend)
    return rows


def _queue(g, who):
    from . import patching
    return patching.queue(g["asset_id"], "agent_update", who)


@router.post("/monitoring/agents/{gid}/update")
def agent_update_one(gid: int, u=Depends(user)):
    require(u, "Admin")
    g = q("SELECT * FROM agents WHERE id=?", (gid,), one=True)
    if not g: raise HTTPException(404)
    st, _l, hint = ag.update_state(g, pending=g["asset_id"] in pending_assets())
    if st == "current": return go("/monitoring/agents", f"{g['hostname']} already runs agent {g['version']}")
    if st == "pending": return go("/monitoring/agents", f"{g['hostname']}: update already queued")
    if st != "ready": return go("/monitoring/agents", f"{g['hostname']}: {hint or 'not eligible for remote update'}")
    jid = _queue(g, u["username"])
    audit(u, f"agent update: queued agent_update job #{jid} for agent {gid} ({g['hostname']}, {g['version']} -> {ag.AGENT_VERSION})")
    return go("/monitoring/agents", f"Update to {ag.AGENT_VERSION} queued for {g['hostname']} (job #{jid}); the agent picks it up on its next check-in (about a minute)")


@router.post("/monitoring/agents/update-all")
def agent_update_all(u=Depends(user)):
    require(u, "Admin")
    rows = annotate(q("SELECT * FROM agents WHERE revoked=0 ORDER BY lower(hostname)"))
    ready = [g for g in rows if g["upd_state"] == "ready"]
    reinstall = [g["hostname"] for g in rows if g["upd_state"] == "reinstall"]
    jids = [_queue(g, u["username"]) for g in ready]
    audit(u, f"agent update: update all outdated -> queued {len(jids)} agent_update job(s) ({', '.join(map(str, jids)) or 'none'}); "
             f"{len(reinstall)} need the installer re-run once")
    msg = f"Update to {ag.AGENT_VERSION} queued for {len(jids)} agent(s)"
    if reinstall: msg += f"; {len(reinstall)} older agent(s) need the installer re-run once ({', '.join(reinstall[:10])})"
    return go("/monitoring/agents", msg)


JINJA = {}
