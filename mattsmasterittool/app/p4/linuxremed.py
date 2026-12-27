"""Per-finding Linux remediation pages (LS-03): fix preview with SSG risk notes, selectable sets, export of a playbook/script for ONLY the chosen findings, and the gated change.
Generating or exporting a fix never touches a host. Queuing a change needs an administrator, the explicit confirmations the rule requires, and still waits for change approval (and Settings -> Ansible live)."""
from __future__ import annotations
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, Response
from urllib.parse import quote
from ..db import q
from ..main import user, require, render, audit
from ..compliance import linux_remediation as lr

router = APIRouter()
SCHEMA = lr.SCHEMA
ROLES = ("ISSO", "Server", "Network")
SRC = ("oscap", "linux-evidence")

def _is_admin(u): return bool(u.get("is_platform_admin") or u.get("is_admin"))
def _msg(url, m): return RedirectResponse(f"{url}{'&' if '?' in url else '?'}msg={quote(m)}", 303)

def _rows(asset_id=0):
    rows = (
        q("SELECT f.id, f.asset_id, f.ref, f.title, f.severity, f.source, f.status, a.name AS asset FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.source IN ('oscap','linux-evidence') AND f.status IN ('Open','Pending Verification') AND f.asset_id=? ORDER BY a.name COLLATE NOCASE, f.ref", (asset_id,))
        if asset_id else
        q("SELECT f.id, f.asset_id, f.ref, f.title, f.severity, f.source, f.status, a.name AS asset FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.source IN ('oscap','linux-evidence') AND f.status IN ('Open','Pending Verification') ORDER BY a.name COLLATE NOCASE, f.ref")
    )
    out = []
    for r in rows:
        fx = lr.fix_for(r["asset_id"], r["ref"])
        if fx: out.append(dict(r, fx=fx))
    return out

@router.get("/linux-remediation")
def page(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    require(u, *ROLES, "Admin")
    return render(request, "linux_remediation.html", u, rows=_rows(asset_id), asset_id=asset_id, msg=msg, is_admin=_is_admin(u), creds=q("SELECT id,name,kind FROM vault_creds ORDER BY name"))

@router.get("/findings/{fid}/fix")
def preview(fid: int, request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES, "Admin")
    from ..main_p3 import _fget
    f = _fget(fid, u); fx = lr.fix_for_finding(f)
    return render(request, "linux_fix.html", u, f=f, fx=fx, msg=msg, is_admin=_is_admin(u), creds=q("SELECT id,name,kind FROM vault_creds ORDER BY name"))

def _selected(u, fids, write=False):
    from ..main_p3 import _fget
    fs = [_fget(int(x), u, write=write) for x in dict.fromkeys(fids)]
    return [(f, lr.fix_for_finding(f)) for f in fs if f["source"] in SRC]

def _problems(sel, u, confirm):
    admin = _is_admin(u); bad, skipped, ok = [], [], []
    for f, fx in sel:
        if not fx or fx["gate"] == "blocked": skipped.append(f["ref"]); continue
        good, why = lr.check_gate(fx, admin, confirm)
        (ok if good else bad).append(fx if good else f"{f['ref']}: {why}")
    return ok, bad, skipped

@router.post("/linux-remediation/export")
async def export(request: Request, u=Depends(user)):
    require(u, *ROLES, "Admin"); form = await request.form(); fids = form.getlist("fid"); kind = "bash" if form.get("kind") == "bash" else "ansible"; confirm = set(form.getlist("confirm"))
    back = "/linux-remediation" + (f"?asset_id={form.get('asset_id')}" if form.get("asset_id") else "")
    if not fids: return _msg(back, "Select at least one finding")
    sel = _selected(u, fids); ok, bad, skipped = _problems(sel, u, confirm)
    if bad: return _msg(back, "Not exported - " + "; ".join(bad))
    if kind == "ansible": ok = [x for x in ok if x["ansible"]]
    if not ok: return _msg(back, "None of the selected findings has an automated " + ("playbook" if kind == "ansible" else "script") + " fix")
    assets = {f["asset_id"] for f, _ in sel}; name = sel[0][0]["aname"] if len(assets) == 1 else f"{len(assets)} hosts"
    fn, text = lr.build_export(ok, kind, u["username"], name, skipped)
    from .. import remed
    done = {x["rule"] for x in ok}
    for f, fx in sel:
        if fx and fx["rule"] in done: remed.event(f["id"], u["username"], "Change", f"{kind} fix exported for this rule only (not applied)")
    audit(u, f"linux fix export {kind}: {', '.join(x['rule'] for x in ok)}" + (f"; skipped {', '.join(skipped)}" if skipped else ""))
    return Response(text, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{fn}"', "X-Content-Type-Options": "nosniff"})

@router.post("/linux-remediation/change")
async def change(request: Request, u=Depends(user)):
    require(u, "Admin"); form = await request.form(); fids = form.getlist("fid"); confirm = set(form.getlist("confirm")); back = "/linux-remediation"
    if not form.get("confirm_apply"): return _msg(back, "Tick 'I understand this queues a change that can modify the host' to create the change")
    sel = _selected(u, fids, write=True)
    if not sel: return _msg(back, "Select at least one finding")
    if len({f["asset_id"] for f, _ in sel}) != 1: return _msg(back, "A change covers one host: select findings of a single asset")
    ok, bad, skipped = _problems(sel, u, confirm); ok = [x for x in ok if x["ansible"]]
    if bad: return _msg(back, "No change created - " + "; ".join(bad))
    if not ok: return _msg(back, "None of the selected findings has an automated playbook fix")
    from .. import runner
    from ..main_p3 import _new_change
    f0 = sel[0][0]; pb = lr.selected_playbook_path(f0["asset_id"], ok, u["username"]); rules = ", ".join(x["rule"] for x in ok)
    cid = _new_change(f0, f"Linux remediation {f0['aname']}: {len(ok)} rule(s)", f"Per-rule remediation for ONLY: {rules}.\n\nPlaybook: {pb.rsplit('/', 1)[-1]}. Preview runs --check --diff now; the real run needs change approval and Settings -> Ansible live.\n"
                      + "\n".join(f"[{x['rule']}] " + " ".join(x["notes"]) for x in ok if x["notes"]), u, None, backout="Restore from the pre-change snapshot/backup; re-run the compliance scan to verify.")
    job = {"ip": f0["aip"], "host": f0["aip"], "cred_id": form.get("cred_id") or None, "finding_id": f0["id"]}
    pj = runner.queue_preview(cid, pb, job); rj = runner.queue_job(cid, pb, job)
    from .. import remed
    for f, fx in sel: remed.event(f["id"], u["username"], "Change", f"change #{cid}: per-rule fix, --check preview job #{pj}, run job #{rj} after approval")
    audit(u, f"linux remediation change #{cid} for rules {rules} (confirm: {','.join(sorted(confirm)) or 'none'}), preview job #{pj}, run job #{rj} after approval")
    return _msg(f"/changes/{cid}", f"Change #{cid} created for {len(ok)} rule(s): --check preview job #{pj} queued; the real run waits for approval")
