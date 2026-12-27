"""Evidence results and sign-off (LS-02 Linux, B-10 network): per-asset view of collected evidence (read-only; SHA-256 per artifact), raw artifact download,
human sign-off / attestation for review rows, and the optional AI / baseline settings. One model, three domains: /linux-evidence (OpenSCAP notchecked rules, app/compliance/
linux_evidence.py), /windows-evidence (B-64 Windows config evidence proposals, app/compliance/wincfg/store.py) and /network-evidence (network STIG rules proven from stored configs, app/compliance/net_proofs.py). Mutations are CSRF-protected by the global middleware."""
from __future__ import annotations
import os, re
from fastapi import APIRouter, Request, Depends, HTTPException, Form, File, UploadFile
from fastapi.responses import RedirectResponse, PlainTextResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..compliance import linux_evidence as le, net_proofs as npf, cstatus as _cst

router = APIRouter()
SCHEMA = le.SCHEMA
ROLES = ("ISSO", "Server")
NET_ROLES = ("ISSO", "Network")
VIEW_ROLES = ("ISSO", "Network", "Server")   # who may open the three evidence pages (read); sign-off keeps _roles(domain)
PAGE = {"linux": "/linux-evidence", "network": "/network-evidence", "windows": "/windows-evidence"}

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(linux_evid_results)")}
        if "domain" not in have: c.execute("ALTER TABLE linux_evid_results ADD COLUMN domain TEXT DEFAULT 'linux'")
        for col in ("proposed_verdict", "proposed_by"):   # B-64 pre-filled sign-off
            if col not in have: c.execute(f"ALTER TABLE linux_evid_results ADD COLUMN {col} TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS ix_lev_domain ON linux_evid_results(domain, asset_id)")

def _ai_on():
    """The AI stack's on/off switch read straight from settings, so the page does not import an AI module while AI is off (B-64)."""
    return (q("SELECT v FROM settings WHERE k='ai_enabled'", one=True) or {}).get("v") == "on"

def _roles(domain): return NET_ROLES if domain == "network" else ROLES

def _rows(asset_id=None, domain="linux"):
    rows = (
        q("SELECT r.*, a.name AS asset FROM linux_evid_results r JOIN assets a ON a.id=r.asset_id WHERE r.id IN (SELECT MAX(id) FROM linux_evid_results GROUP BY asset_id, rule) AND COALESCE(r.domain,'linux')=? AND r.asset_id=? ORDER BY a.name COLLATE NOCASE, r.rule", (domain, asset_id))
        if asset_id else
        q("SELECT r.*, a.name AS asset FROM linux_evid_results r JOIN assets a ON a.id=r.asset_id WHERE r.id IN (SELECT MAX(id) FROM linux_evid_results GROUP BY asset_id, rule) AND COALESCE(r.domain,'linux')=? ORDER BY a.name COLLATE NOCASE, r.rule", (domain,))
    )
    vis = {a["id"] for a in q("SELECT id FROM assets")}   # scoped to the signed-in tenant by the database scope hook
    rows = [r for r in rows if r["asset_id"] in vis]
    _excs = {}
    for r in rows:
        r["eff"] = le.effective(r); r["items"] = [i for i in q("SELECT * FROM linux_evid_items WHERE result_id=? ORDER BY id", (r["id"],)) if os.path.exists(i["path"] or "")]; r["bucket_label"] = le.BUCKET_LABEL.get(r["bucket"], r["bucket"])
        r["open"] = r["eff"] in ("review", "attest")
        from . import evidence as _ev
        _stale = bool(r["items"]) and _ev.worst([_ev.freshness(i) for i in r["items"]]) == "stale"
        r["state"] = _cst.control_status([r["eff"]], _cst.exceptions_matching(_excs.setdefault(r["asset_id"], _cst.exceptions_for(r["asset_id"])), r.get("rule"), _cst.ids_of(r.get("ctrl_ids"))), stale=_stale)
        r["state_label"] = _cst.label(r["state"]); r["stale"] = _stale
        r["state_note"] = _cst.status_note(_cst.exceptions_matching(_excs[r["asset_id"]], r.get("rule"), _cst.ids_of(r.get("ctrl_ids"))))
        r["label"] = _ev.label(r["id"]); r["ai_run"] = (q("SELECT id FROM ai_runs WHERE result_id=? ORDER BY id DESC LIMIT 1", (r["id"],), one=True) or {}).get("id")
    return rows

def device_summary(rows):
    """B-73: one line per device with its check results, devices that need attention first (worst first).
    Attention = failed checks, then checks waiting for a sign-off. The OS comes from the asset; a blank OS reads "OS not set"."""
    ids = sorted({r["asset_id"] for r in rows})
    meta = {a["id"]: a for a in q("SELECT id, name, os_version FROM assets")} if ids else {}
    out = {}
    for r in rows:
        d = out.setdefault(r["asset_id"], dict(id=r["asset_id"], name=r["asset"], passed=0, failed=0, signoff=0, na=0, exception=0, total=0))
        d["total"] += 1
        e = r.get("state") or _cst.control_status([r["eff"]])   # B-74: the one status rule
        if e == "fail": d["failed"] += 1
        elif e == "pass": d["passed"] += 1
        elif e == "na": d["na"] += 1
        elif e == "exception": d["exception"] += 1
        else: d["signoff"] += 1
    res = []
    for d in out.values():
        os_ = ((meta.get(d["id"]) or {}).get("os_version") or "").strip()
        d["os"] = os_ or "OS not set"; d["os_missing"] = not os_
        d["attention"] = d["failed"] + d["signoff"]
        res.append(d)
    res.sort(key=lambda d: (-d["failed"], -d["signoff"], (d["name"] or "").lower()))
    return res

def _page(request, u, domain, asset_id, msg):
    require(u, *VIEW_ROLES, "Admin")   # same viewers as the menu entry (nav_registry config_evidence): the Windows page used to leave Network out
    rows = _rows(asset_id or None, domain); extra = {"devices": device_summary(rows)}
    if domain == "network":
        inv = npf.inventory(); bucketstat = {}
        for r in inv:
            c = bucketstat.setdefault(r["bucket"], dict(total=0, done=0)); c["total"] += 1; c["done"] += 1 if (r["implemented"] or r["bucket"] != "automatable") else 0
        from ..compliance import cfgevidence as cev
        vers = q("SELECT id, ts, sha FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 20", (asset_id,)) if asset_id and q("SELECT 1 FROM assets WHERE id=?", (asset_id,), one=True) else []
        extra = dict(devices=device_summary(rows), lists=cev.list_values(), list_meta=cev.LISTS, versions=vers, b64_rules=len(cev.RULES),
                     bucketstat=sorted(bucketstat.items()), params=npf.params(), param_meta=npf.PARAMS, assets=[a for a in q("SELECT id, name FROM assets ORDER BY name COLLATE NOCASE LIMIT 500") if q("SELECT 1 FROM cfg_versions WHERE asset_id=? LIMIT 1", (a["id"],), one=True)])
    return render(request, "linux_evidence.html", u, rows=rows, asset_id=asset_id, msg=msg, settings=le.get_settings(), plans=le.inventory(), ai_on=le.ai_enabled(), domain=domain,
                  n_open=sum(1 for r in rows if r["open"]), ai_new=_ai_on(), is_admin=bool(u.get("is_platform_admin") or u.get("is_admin")), **extra)

@router.get("/linux-evidence")
def page(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    return _page(request, u, "linux", asset_id, msg)

@router.get("/windows-evidence")
def win_page(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    return _page(request, u, "windows", asset_id, msg)

@router.get("/network-evidence")
def net_page(request: Request, asset_id: int = 0, msg: str = "", u=Depends(user)):
    return _page(request, u, "network", asset_id, msg)

@router.get("/linux-evidence/item/{iid}")
def item(iid: int, u=Depends(user)):
    require(u, *ROLES, *NET_ROLES, "Network", "Admin", "Server")
    i = q("SELECT i.*, r.asset_id FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE i.id=?", (iid,), one=True)
    if not i or not q("SELECT 1 FROM assets WHERE id=?", (i["asset_id"],), one=True) or not os.path.exists(i["path"]): raise HTTPException(404)
    body = f"# command: {i['command']}\n# collected: {i['ts']}  rc={i['rc']}  sha256(body)={i['sha256']}\n" + open(i["path"], errors="replace").read()
    return PlainTextResponse(body, headers={"X-Evidence-SHA256": i["sha256"]})

@router.post("/linux-evidence/{rid}/signoff")
async def sign(rid: int, decision: str = Form(...), note: str = Form(""), password: str = Form(""), file: UploadFile = File(None), u=Depends(user)):
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r or not q("SELECT 1 FROM assets WHERE id=?", (r["asset_id"],), one=True): raise HTTPException(404)
    dom = r.get("domain") or "linux"; base = PAGE[dom]; require(u, *_roles(dom), "Admin")
    from .stigview import _asset; _asset(u, r["asset_id"], True)   # tenant-owned write check
    from . import evidence
    iid = None
    try:
        evidence.precheck(u, rid, decision, note, password)   # refuse a bad password, own-request approval or empty note before anything is stored
        if file is not None and file.filename:
            from ..security import read_upload_limited
            data = await read_upload_limited(file, max_bytes=32 * 1024 * 1024)
            iid = evidence.store_upload(rid, r["asset_id"], file.filename, data, u["username"])
        v = evidence.signoff(u, rid, decision, note, password)
    except BaseException as e:   # a failure after the file was stored must not leave it behind
        if iid: evidence.discard(iid, u["username"], "sign-off failed: " + type(e).__name__)
        if isinstance(e, ValueError): return RedirectResponse(f"{base}?asset_id={r['asset_id']}&msg={e}", 303)
        raise
    audit(u, f"{dom} evidence sign-off #{rid} {r['rule']} asset #{r['asset_id']} -> {v}"); return RedirectResponse(f"{base}?asset_id={r['asset_id']}&msg=Signed off as {v}", 303)

@router.post("/linux-evidence/settings")
async def settings(request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form(); ep = (f.get("linux_ai_endpoint") or "").strip()
    if ep and not ep.startswith(("http://", "https://")): return RedirectResponse("/linux-evidence?msg=AI endpoint must be an http(s) URL", 303)
    vals = {"linux_ai_enabled": "1" if f.get("linux_ai_enabled") else "0", "linux_ai_endpoint": ep, "linux_ai_model": (f.get("linux_ai_model") or "").strip()[:80],
            "linux_approved_ports": (f.get("linux_approved_ports") or "").strip()[:500], "linux_temp_account_rx": (f.get("linux_temp_account_rx") or "").strip()[:200]}
    for k, v in vals.items(): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    audit(u, "linux evidence settings changed (AI " + ("on" if vals["linux_ai_enabled"] == "1" else "off") + ")"); return RedirectResponse("/linux-evidence?msg=Saved", 303)

@router.post("/network-evidence/params")
async def net_params(request: Request, u=Depends(user)):
    from . import tenancy as ten
    ten.require_platform(u); f = await request.form(); vals = {}
    for k, (d, _l) in npf.PARAMS.items():
        v = str(f.get(k) or "").strip()
        if not v.isdigit() or not 1 <= int(v) <= 10_000_000: return RedirectResponse(f"/network-evidence?msg={k} must be a whole number", 303)
        vals[k] = v
    from ..compliance import cfgevidence as cev
    lists = {}
    for k in cev.LISTS:
        raw = str(f.get("list_" + k) or "").strip()
        if len(raw) > 20000 or re.search(r"[<>\x22\x27\x60]", raw): return RedirectResponse(f"/network-evidence?msg={k}: plain names, addresses or prefixes only", 303)
        lists[k] = "\n".join(sorted({x.strip() for x in re.split(r"[\n,]+", raw) if x.strip()}, key=str.lower))
    for k, v in vals.items(): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"net_param:{k}", v))
    for k, v in lists.items(): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"net_list:{k}", v))
    audit(u, "network evidence limits changed: " + ", ".join(f"{k}={v}" for k, v in sorted(vals.items())) + "; lists set: " + (", ".join(k for k in sorted(lists) if lists[k]) or "none"))
    return RedirectResponse("/network-evidence?msg=Saved", 303)

@router.post("/network-evidence/run/{aid:int}")
def net_run(aid: int, version_id: int = Form(0), u=Depends(user)):
    """Evaluate the latest stored config, or any past version (offline re-audit: the record carries that backup's hash and time)."""
    require(u, *NET_ROLES, "Admin")
    from .stigview import _asset; _asset(u, aid, True)
    v = (q("SELECT id, body FROM cfg_versions WHERE id=? AND asset_id=?", (version_id, aid), one=True) if version_id else
         q("SELECT id, body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,), one=True))
    if not v: return RedirectResponse(f"/network-evidence?msg=No stored configuration for this device yet", 303)
    r = npf.run_asset(aid, v["body"], v["id"], None, "re-audit of config version") or {}
    audit(u, f"network evidence run asset #{aid} config version #{v['id']}: {r.get('platform') or 'unknown platform'}, {r.get('n', 0)} rules, {r.get('changed', 0)} updated")
    return RedirectResponse(f"/network-evidence?asset_id={aid}&msg=Evaluated {r.get('n', 0)} rules ({r.get('changed', 0)} new or changed)", 303)
