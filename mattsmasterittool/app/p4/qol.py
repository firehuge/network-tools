"""Enterprise UX & QoL pack (ISO/IEC 20000-1:2018 clauses 7.5 / 8.5 / 8.6, ITIL Version 5 digital experience + automation governance).

* Role-based sidebar workspaces (All Tools / Helpdesk / ISSO / NOC / PM) + pinned favorites, persisted per user in SQLite (ui_prefs).
* Live record lookup for the Ctrl-K palette: GET /api/search/quick (tenant SQL scope + RBAC; customers only their own tickets + Self-Service KB).
* Jobs & notifications drawer: GET /api/activity/drawer (recent jobs, pending approvals, alerts / assigned tickets), POST /api/activity/seen.
* Credential vault "Test All": POST /vault/test-all (config + decrypt + connector reachability; never returns or logs a secret).
* Config drift -> Change: POST /netcfg/drift/{id}/link-change and /netcfg/drift/{id}/unauthorized (audited, itsm_events timeline).
* 1-click evidence pack (ZIP: evidence.html + record.json + manifest.json with SHA-256): GET /tickets/{id}/evidence-pack, /changes/{id}/evidence-pack.
* Global admin "View as role": POST /preview/start, /preview/exit. Preview lowers privileges for display and blocks every mutating request."""
import io, json, re, socket, hashlib, zipfile, html as _h, datetime as dt
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Request, Depends, HTTPException, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from ..db import q, ex, now
from ..main import user, render, audit, require
from .. import nav as _nav
from ..main_p2 import go

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS ui_prefs(username TEXT NOT NULL, k TEXT NOT NULL, v TEXT, updated TEXT, PRIMARY KEY(username, k));
CREATE TABLE IF NOT EXISTS activity_jobs(id INTEGER PRIMARY KEY, kind TEXT, title TEXT, status TEXT, started TEXT, finished TEXT, who TEXT, org_id INTEGER, detail TEXT, link TEXT);
CREATE INDEX IF NOT EXISTS ix_activity_jobs_ts ON activity_jobs(started);
"""
def migrate():
    from ..db import conn
    with conn() as c: c.executescript(SCHEMA)

PREVIEW_ROLES = [("customer", "Customer"), ("helpdesk", "Help Desk"), ("isso", "ISSO"), ("network", "Network"), ("pm", "PM")]   # alphabetical
PREVIEW_WS = {"helpdesk": "helpdesk", "isso": "isso", "network": "noc", "pm": "pm", "customer": "all"}
RUNNING = {"queued", "running", "in progress", "pending", "started"}

# ---------- prefs ----------
def pref(username, k, d=None):
    r = q("SELECT v FROM ui_prefs WHERE username=? AND k=?", (username, k), one=True)
    return r["v"] if r and r.get("v") is not None else d
def set_pref(username, k, v):
    ex("INSERT INTO ui_prefs(username, k, v, updated) VALUES(?,?,?,?) ON CONFLICT(username, k) DO UPDATE SET v=excluded.v, updated=excluded.updated", (username, k, v, now()))

def workspace(u):
    if not u: return "all"
    if u.get("preview_role"): return PREVIEW_WS.get(u.get("preview_key"), "all")
    v = pref(u["username"], "workspace")
    return v if v in dict(_nav.WORKSPACES) else _nav.default_workspace(u)

def pins(u):
    if not u: return []
    try: P = json.loads(pref(u["username"], "pins", "[]") or "[]")
    except Exception: P = []
    allowed = {x["h"]: x for x in _nav.palette_items(u)}
    return [{"h": h, "l": allowed[h]["l"]} for h in P if h in allowed]

def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")

def _job(kind, title, status, who, org_id=None, detail="", link=""):
    return ex("INSERT INTO activity_jobs(kind, title, status, started, finished, who, org_id, detail, link) VALUES(?,?,?,?,?,?,?,?,?)",
              (kind, title[:200], status, now(), now() if status.lower() not in RUNNING else None, who, org_id, detail[:500], link))

def _csrf(request, data=None):
    """Defense in depth: CSRFMiddleware already requires the token on these browser-session /api/* routes."""
    import secrets
    from ..security import CSRF_SESSION_KEY
    exp = request.session.get(CSRF_SESSION_KEY); tok = request.headers.get("x-csrf-token") or (data or {}).get("csrf_token")
    if not exp or not tok or not secrets.compare_digest(str(exp), str(tok)): raise HTTPException(403, "CSRF token missing or invalid")

@router.post("/api/ui/workspace")
async def ui_workspace(request: Request, u=Depends(user)):
    ct = request.headers.get("content-type", "")
    data = (await request.json()) if "json" in ct else dict(await request.form())
    _csrf(request, data)
    ws = str(data.get("workspace", ""))
    if ws not in dict(_nav.WORKSPACES): raise HTTPException(400, "Unknown workspace")
    set_pref(u["username"], "workspace", ws); audit(u, f"ui workspace set to {ws}")
    if "json" in ct: return {"ok": True, "workspace": ws}
    back = str(data.get("back") or "/")
    return RedirectResponse(back if back.startswith("/") and not back.startswith("//") else "/", 303)

@router.get("/api/ui/pins")
def ui_pins_get(u=Depends(user)): return {"pins": pins(u)}

@router.post("/api/ui/pins")
async def ui_pins(request: Request, u=Depends(user)):
    _csrf(request)
    data = await request.json()
    href = str(data.get("href", "")); on = bool(data.get("pinned", True))
    allowed = {x["h"] for x in _nav.palette_items(u)}
    if href not in allowed: raise HTTPException(400, "That page is not in your menu")
    cur = [p["h"] for p in pins(u)]
    if on and href not in cur:
        if len(cur) >= 12: raise HTTPException(400, "Up to 12 pinned pages")
        cur.append(href)
    if not on: cur = [h for h in cur if h != href]
    set_pref(u["username"], "pins", json.dumps(cur)); audit(u, f"ui {'pinned' if on else 'unpinned'} {href}")
    return {"ok": True, "pins": pins(u)}

# ---------- Ctrl-K live lookup ----------
@router.get("/api/search/quick")
def quick_search(request: Request, q_: str = Query("", alias="q"), u=Depends(user)):
    term = (q_ or "").strip()[:80]
    if len(term) < 2: return {"q": term, "results": []}
    like, K, out = f"%{term}%", term.upper(), []
    def add(t, title, sub, href): out.append({"type": t, "title": title, "sub": sub or "", "href": href})
    if _nav.is_customer_only(u):
        for r in q("SELECT id, title, status, ticket_key FROM tickets WHERE requester=? AND (title LIKE ? OR ticket_key=?) ORDER BY id DESC LIMIT 6", (u["username"], like, K)):
            add("Ticket", f"{r['ticket_key'] or '#%d' % r['id']} {r['title']}", r["status"], f"/portal/t/{r['id']}")
        for r in q("SELECT id, title FROM kb_articles WHERE status='Published' AND audience='Self-Service' AND (title LIKE ? OR tags LIKE ?) ORDER BY title LIMIT 6", (like, like)):
            add("KB article", r["title"], "Self-Service", f"/portal/kb/{r['id']}")
        return {"q": term, "results": out}
    co = lambda h: _nav.can_open(u, h)
    if co("/assets"):
        if _nav.is_business_only(u):   # E-00: business fields only, and no lookup by IP
            from .. import bizassets as _bz
            for r in _bz.search_rows(term)[:6]: add("Asset", r["title"], r["sub"], r["href"])
        else:
            for r in q("SELECT id, name, ip, type FROM assets WHERE name LIKE ? OR ip LIKE ? ORDER BY name LIMIT 6", (like, like)):
                add("Asset", r["name"], " · ".join(x for x in (r["ip"], r["type"]) if x), f"/assets/{r['id']}")
    if co("/tickets"):
        for r in q("SELECT id, title, status, priority, ticket_key FROM tickets WHERE title LIKE ? OR ticket_key=? OR ticket_key LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
            add("Ticket", f"{r['ticket_key'] or '#%d' % r['id']} {r['title']}", f"{r['priority'] or ''} · {r['status'] or ''}", f"/tickets/{r['id']}")
    if co("/changes"):
        for r in q("SELECT id, title, status, change_key FROM changes WHERE title LIKE ? OR change_key=? OR change_key LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
            add("Change", f"{r['change_key'] or '#%d' % r['id']} {r['title']}", r["status"], f"/changes/{r['id']}")
    if co("/problems"):
        for r in q("SELECT id, title, status, problem_key FROM problems WHERE title LIKE ? OR problem_key=? OR problem_key LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
            add("Problem", f"{r['problem_key']} {r['title']}", r["status"], f"/problems/{r['id']}")
    if co("/projects"):
        for r in q("SELECT id, name, status, kind FROM projects WHERE name LIKE ? ORDER BY name LIMIT 6", (like,)):
            add("Project", r["name"], " · ".join(x for x in ((r.get("kind") or "project").title(), r["status"]) if x), f"/projects/{r['id']}")
    if u.get("is_platform_admin") and co("/proposals"):   # internal-only: never for customers / tenant-scoped accounts
        for r in q("SELECT id, number, name, stage FROM bd_opps WHERE name LIKE ? OR number=? OR customer_name LIKE ? ORDER BY id DESC LIMIT 6", (like, K, like)):
            add("Proposal", f"{r['number']} {r['name']}", r["stage"], f"/proposals/{r['id']}")
    if co("/services"):
        for r in q("SELECT id, name, tier, status FROM services WHERE name LIKE ? ORDER BY name LIMIT 6", (like,)):
            add("Service", r["name"], " · ".join(x for x in (r["tier"], r["status"]) if x), f"/services/{r['id']}")
    if co("/kb"):
        for r in q("SELECT id, title, audience FROM kb_articles WHERE (title LIKE ? OR tags LIKE ?) AND (status='Published' OR who=?) ORDER BY title LIMIT 6", (like, like, u["username"])):
            add("KB article", r["title"], r["audience"] or "Internal", f"/kb/a/{r['id']}")
    if co("/finance/procurement"):
        try:
            for r in q("SELECT id, number, title, status, total_est, total_sel FROM fin_requests WHERE title LIKE ? OR number=? OR number LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
                add("Purchase request", f"{r['number']} {r['title']}", f"{r['status']} · ${(r['total_sel'] or r['total_est'] or 0):,.0f}", f"/finance/requests/{r['id']}")
            for r in q("SELECT o.id, o.po_number, o.status, o.total, v.name vname FROM fin_orders o LEFT JOIN vendors v ON v.id=o.vendor_id WHERE o.po_number=? OR o.po_number LIKE ? OR v.name LIKE ? ORDER BY o.id DESC LIMIT 6", (K, K + "%", like)):
                add("Purchase order", f"{r['po_number']} {r['vname'] or ''}".strip(), f"{r['status']} · ${(r['total'] or 0):,.0f}", f"/finance/orders/{r['id']}")
        except Exception: pass
    if co("/people"):   # work directory fields only; HR cases are never searched here
        for r in q("SELECT id, full_name, title, department FROM people WHERE full_name LIKE ? OR title LIKE ? OR department LIKE ? OR work_email LIKE ? ORDER BY lower(full_name) LIMIT 6", (like, like, like, like)):
            add("Person", r["full_name"], " · ".join(x for x in (r["title"], r["department"]) if x), f"/people/{r['id']}")
    try:   # Compliance Hub records (RBAC + tenant SQL scope inside)
        from . import cmppack; cmppack.search(u, like, K, add)
    except Exception: pass
    if co("/vendors"):
        for r in q("SELECT id, name, rep_name FROM vendors WHERE name LIKE ? ORDER BY name LIMIT 6", (like,)):
            add("Vendor", r["name"], r.get("rep_name") or "Vendor", f"/vendors/{r['id']}")
    return {"q": term, "results": out}

# ---------- jobs & notifications drawer ----------
def _jobs(u):
    J = []
    rows = q("SELECT * FROM activity_jobs ORDER BY id DESC LIMIT 15")
    orgs = set(u.get("tenant_orgs") or [])
    for r in rows:
        if u.get("is_platform_admin") or r["who"] == u["username"] or (r["org_id"] is not None and r["org_id"] in orgs):
            J.append({"id": f"a{r['id']}", "kind": r["kind"], "title": r["title"], "status": r["status"], "ts": r["started"], "href": r["link"] or ""})
    try:
        for r in q("SELECT id, name, status, created, finished FROM scan_jobs ORDER BY id DESC LIMIT 8"):
            J.append({"id": f"s{r['id']}", "kind": "Scan", "title": r["name"] or f"Scan #{r['id']}", "status": r["status"] or "", "ts": r["finished"] or r["created"], "href": "/scans"})
    except Exception: pass
    try:
        for r in q("SELECT id, vendor, action, status, ts FROM harden_runs ORDER BY id DESC LIMIT 5"):
            J.append({"id": f"h{r['id']}", "kind": "Hardening", "title": f"{r['vendor'] or ''} {r['action'] or ''}".strip() or f"Run #{r['id']}", "status": r["status"] or "", "ts": r["ts"], "href": "/compliance"})
    except Exception: pass
    if u.get("is_platform_admin"):
        try:
            for r in q("SELECT id, playbook, status, ts, finished FROM ansible_jobs ORDER BY id DESC LIMIT 5"):
                J.append({"id": f"j{r['id']}", "kind": "Automation", "title": r["playbook"] or f"Job #{r['id']}", "status": r["status"] or "", "ts": r["finished"] or r["ts"], "href": "/jobs"})
            for r in q("SELECT id, status, started, finished FROM cmdb_sync_runs ORDER BY id DESC LIMIT 5"):
                J.append({"id": f"c{r['id']}", "kind": "Discovery", "title": f"CMDB sync #{r['id']}", "status": r["status"] or "", "ts": r["finished"] or r["started"], "href": "/cmdb/sync"})
        except Exception: pass
    for j in J: j["running"] = (j["status"] or "").lower() in RUNNING
    J.sort(key=lambda j: (j["ts"] or ""), reverse=True)
    return J[:12]

def drawer_data(u):
    seen = pref(u["username"], "drawer_seen", "") or ""
    jobs, appr, notes = _jobs(u), [], []
    if not _nav.is_customer_only(u):
        try:
            from . import approvals
            appr = [{"title": a["title"], "sub": f"{a['kind']} · {a['step']}", "href": a["url"]} for a in approvals.inbox(u) if not a.get("mine")][:8]
        except Exception: appr = []
        if _nav.can_open(u, "/alerts"):
            for r in q("SELECT id, ts, severity, message FROM alerts WHERE resolved_ts IS NULL AND lower(COALESCE(severity,'')) IN ('critical','high','error') ORDER BY id DESC LIMIT 5"):
                notes.append({"title": (r["message"] or "")[:120], "sub": f"Alert · {r['severity']}", "href": "/alerts", "ts": r["ts"]})
        for r in q("SELECT id, title, ticket_key, priority, created FROM tickets WHERE assignee=? AND status NOT IN ('Resolved','Closed') ORDER BY id DESC LIMIT 5", (u["username"],)):
            notes.append({"title": f"{r['ticket_key'] or '#%d' % r['id']} {r['title']}", "sub": f"Assigned to you · {r['priority'] or ''}", "href": f"/tickets/{r['id']}", "ts": r["created"]})
        try:   # HR members only: a count, never case content
            from . import hr as _hr
            if _hr.is_hr(u):
                n = _hr.open_count()
                if n: notes.append({"title": f"{n} open HR request(s) in the HR queue", "sub": "HR", "href": "/hr?view=queue", "ts": ""})
        except Exception: pass
    unread = sum(1 for x in notes + jobs if (x.get("ts") or "") > seen)
    return {"jobs": jobs, "approvals": appr, "notifications": notes, "unread": unread, "pending": len(appr) + sum(1 for j in jobs if j["running"]),
            "badge": unread + len(appr), "seen": seen}

@router.get("/api/activity/drawer")
def activity_drawer(u=Depends(user)): return drawer_data(u)

@router.post("/api/activity/seen")
def activity_seen(request: Request, u=Depends(user)):
    _csrf(request)
    set_pref(u["username"], "drawer_seen", now()); return {"ok": True}

# ---------- credential vault: Test All ----------
SAFE = {"ok": "Pass", "warn": "Warn", "fail": "Fail"}
def _check_vault(c):
    from ..scanner import _dec, CRED_KINDS
    res = []
    if c["kind"] not in CRED_KINDS: res.append(("fail", "Unknown credential type"))
    try: s = _dec(c["secret_enc"]) if c.get("secret_enc") else None
    except Exception: s = False
    if s is False: res.append(("fail", "Secret cannot be decrypted (data key changed?) - re-enter it"))
    elif not s: res.append(("fail", "No secret saved"))
    if c["kind"] in ("ssh_password", "ssh_key", "winrm", "account", "snmp") and not (c.get("username") or "").strip(): res.append(("warn", "Username is empty"))
    if c.get("port") is not None and not (0 < int(c["port"] or 0) < 65536): res.append(("fail", "Port out of range"))
    if c.get("rotation_due") and str(c["rotation_due"])[:10] < dt.date.today().isoformat(): res.append(("warn", "Rotation overdue"))
    if not c.get("last_used"): res.append(("warn", "Never used by a scan or job"))
    worst = "fail" if any(r[0] == "fail" for r in res) else "warn" if res else "ok"
    return {"kind": "Vault credential", "name": c["name"], "type": CRED_KINDS.get(c["kind"], c["kind"]), "status": SAFE[worst],
            "detail": "; ".join(m for _, m in res) or "Decrypts; required fields present"}

PORTS = {"api": 443, "ssh": 22, "snmp": 161, "winrm": 5986}
def _check_conn(d):
    from ..cloud import dec
    msgs, worst = [], "ok"
    try: dec(d["creds_enc"]) if d.get("creds_enc") else None
    except Exception: msgs.append("Stored login cannot be decrypted"); worst = "fail"
    if not d.get("enabled", 1): msgs.append("Connector disabled"); worst = "warn" if worst == "ok" else worst
    host, port = (d.get("host") or d.get("ip") or "").strip(), int(d.get("port") or PORTS.get(d.get("method"), 443))
    if d.get("method") == "snmp": msgs.append("SNMP is UDP: reachability is tested by the next poll")
    elif not host: msgs.append("No host"); worst = "fail"
    else:
        try:
            socket.create_connection((host, port), timeout=2).close(); msgs.append(f"TCP {port} reachable")
        except Exception as e:
            msgs.append(f"TCP {port} not reachable ({type(e).__name__})"); worst = "fail"
    return {"kind": "Device connector", "name": f"{d.get('aname') or 'asset'} ({d.get('method')})", "type": d.get("vendor") or d.get("method") or "", "status": SAFE[worst], "detail": "; ".join(msgs)}

def test_all(u):
    creds = q("SELECT id, name, kind, username, secret_enc, port, last_used, rotation_due FROM vault_creds ORDER BY name")
    out = [_check_vault(c) for c in creds]
    try: conns = q("SELECT d.*, a.name aname, a.ip ip FROM device_creds d JOIN assets a ON a.id=d.asset_id ORDER BY a.name LIMIT 64")
    except Exception: conns = []
    with ThreadPoolExecutor(max_workers=16) as pool: out += list(pool.map(_check_conn, conns))
    return out

@router.post("/vault/test-all")
def vault_test_all(request: Request, u=Depends(user)):
    from ..main_p3 import SCAN_ROLES
    require(u, *SCAN_ROLES)
    res = test_all(u)
    n = {k: sum(1 for r in res if r["status"] == k) for k in ("Pass", "Warn", "Fail")}
    summary = f"{len(res)} checked: {n['Pass']} pass, {n['Warn']} warn, {n['Fail']} fail"
    _job("Credential health", "Credential & connector Test All", "Done", u["username"], detail=summary, link="/vault")
    audit(u, f"credential vault Test All - {summary} (no secrets read out or logged)")
    if "json" in request.headers.get("accept", ""): return {"summary": summary, "results": res}
    from ..scanner import CRED_KINDS
    return render(request, "vault.html", u, creds=q("SELECT id,name,kind,username,port,sudo,note,created,who,last_used FROM vault_creds ORDER BY name"), kinds=CRED_KINDS,
                  msg="", results=res, summary=summary)

# ---------- config drift -> change ----------
CHANGE_OK = ("Approved", "Scheduled", "In Progress", "Implemented", "Completed")
def _drift(u, did):
    d = q("SELECT d.*, a.name, a.org_id FROM cfg_drift d JOIN assets a ON a.id=d.asset_id WHERE d.id=?", (did,), one=True)
    if not d: raise HTTPException(404, "Not found")
    from .netcfg import _asset_guard
    _asset_guard(u, d["asset_id"], write=True)
    return d

def change_ref(ref):
    ref = (ref or "").strip().upper()
    if re.fullmatch(r"CHG-?\d+", ref):
        r = q("SELECT * FROM changes WHERE change_key=?", (ref if "-" in ref else "CHG-" + ref[3:],), one=True)
        if r: return r
        ref = re.sub(r"\D", "", ref)
    return q("SELECT * FROM changes WHERE id=?", (int(ref),), one=True) if ref.isdigit() else None

def drift_for_diff(aid, vb_id):
    return q("SELECT d.*, c.change_key, c.title ctitle, c.status cstatus FROM cfg_drift d LEFT JOIN changes c ON c.id=d.change_id WHERE d.asset_id=? AND (d.version_id=? OR d.status='Open') ORDER BY (d.version_id=?) DESC, d.id DESC LIMIT 1", (aid, vb_id, vb_id), one=True)

def linkable_changes():
    return q("SELECT id, change_key, title, status FROM changes WHERE status IN ('Approved','Scheduled','In Progress','Implemented','Completed') ORDER BY id DESC LIMIT 50")

@router.post("/netcfg/drift/{did}/link-change")
def drift_link_change(did: int, u=Depends(user), change: str = Form(...), note: str = Form("")):
    d = _drift(u, did); c = change_ref(change)
    back = f"/netcfg/{d['asset_id']}/diff?a={d['baseline_id']}&b={d['version_id']}"
    if not c: return go(back, "Change not found (use a CHG key you can open)")
    if c["status"] not in CHANGE_OK: return go(back, f"{c['change_key'] or c['id']} is {c['status']}: only an approved change can authorize drift")
    ex("UPDATE cfg_drift SET status='Authorized', change_id=?, who=?, resolved_ts=?, note=? WHERE id=?", (c["id"], u["username"], now(), (note or f"authorized by {c['change_key']}")[:500], did))
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (c["id"], "asset", d["asset_id"], d["name"]))
    ex("INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('change',?,?,?,'config_drift',NULL,?)", (c["id"], now(), u["username"], f"drift #{did} on {d['name']} linked (+{d['added']}/-{d['removed']})"))
    audit(u, f"config drift #{did} on asset #{d['asset_id']} linked to change {c['change_key'] or c['id']} (authorized)")
    return go(back, f"Drift #{did} linked to {c['change_key'] or c['id']} - marked Authorized")

@router.post("/netcfg/drift/{did}/unauthorized")
def drift_unauthorized(did: int, u=Depends(user), note: str = Form("")):
    d = _drift(u, did)
    ex("UPDATE cfg_drift SET status='Unauthorized', who=?, resolved_ts=NULL, note=? WHERE id=?", (u["username"], (note or "flagged as unauthorized drift")[:500], did))
    audit(u, f"config drift #{did} on asset #{d['asset_id']} flagged UNAUTHORIZED")
    return go(f"/netcfg/{d['asset_id']}/diff?a={d['baseline_id']}&b={d['version_id']}", f"Drift #{did} flagged as unauthorized - open a change to review or roll back")

# ---------- evidence pack ----------
def _audit_for(word, rid, extra=()):
    pats = [re.compile(rf"\b{word} #?{rid}\b", re.I)] + [re.compile(re.escape(x), re.I) for x in extra if x]
    rows = q("SELECT id, ts, who, action, hash FROM audit WHERE action LIKE ? ORDER BY id LIMIT 2000", (f"%{rid}%",))
    return [r for r in rows if any(p.search(r["action"] or "") for p in pats)]

def _pack(kind, rec, sections, u):
    key = rec.get("ticket_key") or rec.get("change_key") or f"{kind}-{rec['id']}"
    gen = now()
    css = "body{font:14px system-ui,sans-serif;margin:24px;color:#111}h1{font-size:20px}h2{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:22px}table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;font-size:12px}th{background:#f1f3f5}.muted{color:#555;font-size:12px}"
    def tbl(rows):
        if not rows: return "<p class=muted>None recorded.</p>"
        cols = list(rows[0].keys())
        return "<table><tr>" + "".join(f"<th>{_h.escape(str(c))}</th>" for c in cols) + "</tr>" + "".join("<tr>" + "".join(f"<td>{_h.escape('' if r.get(c) is None else str(r.get(c)))}</td>" for c in cols) + "</tr>" for r in rows) + "</table>"
    body = [f"<h1>Evidence pack: {_h.escape(key)} {_h.escape(rec.get('title') or '')}</h1>",
            f"<p class=muted>Generated {_h.escape(gen)} by {_h.escape(u['username'])} from MMIT. ISO/IEC 20000-1:2018 clauses 7.5 (documented information), 8.5.1 / 8.6. Self-contained, offline. File hashes are in manifest.json.</p>",
            "<h2>Record</h2>" + tbl([{"field": k, "value": v} for k, v in rec.items() if v not in (None, "")])]
    for title, rows in sections: body.append(f"<h2>{_h.escape(title)}</h2>" + tbl(rows))
    doc = f"<!doctype html><html lang='en'><head><meta charset=utf-8><title>Evidence pack {_h.escape(key)}</title><style>{css}</style></head><body>{''.join(body)}</body></html>"
    files = {"evidence.html": doc.encode(), "record.json": json.dumps({"record": rec, "sections": dict(sections), "generated": gen, "by": u["username"]}, indent=1, default=str).encode()}
    man = {"record": key, "generated": gen, "by": u["username"], "standard": "ISO/IEC 20000-1:2018 + Amd 1:2024; ITIL Version 5", "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)} for n, b in files.items()}}
    files["manifest.json"] = json.dumps(man, indent=1).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items(): z.writestr(n, b)
    data = buf.getvalue()
    _job("Evidence pack", f"Evidence pack {key}", "Done", u["username"], org_id=rec.get("org_id"), detail=f"sha256 {hashlib.sha256(data).hexdigest()}", link=f"/{'tickets' if kind == 'INC' else 'changes'}/{rec['id']}")
    audit(u, f"evidence pack exported for {key} ({'ticket' if kind == 'INC' else 'change'} #{rec['id']}) sha256={hashlib.sha256(data).hexdigest()[:16]}")
    fn = re.sub(r"[^A-Za-z0-9_-]", "_", key) + "-evidence.zip"
    return Response(data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{fn}"'})

def _ev(kind, rid): return q("SELECT ts, actor, field, old, new FROM itsm_events WHERE kind=? AND ref_id=? ORDER BY id", (kind, rid))

@router.get("/tickets/{tid}/evidence-pack")
def ticket_evidence(tid: int, u=Depends(user)):
    _staff(u)
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404, "Not found")
    from . import itsm
    t = dict(t); t.pop("form_data", None)
    try: s = itsm.sla(t); sla = [{"target": k, "value": str(v)} for k, v in (s.items() if isinstance(s, dict) else [])]
    except Exception: sla = []
    secs = [("SLA", sla),
            ("Immutable timeline (itsm_events)", _ev("ticket", tid)),
            ("Major incident war room", q("SELECT ts, author, kind, body FROM war_room_events WHERE ticket_id=? ORDER BY id", (tid,))),
            ("Notes (customer-visible and internal)", q("SELECT ts, author, kind, visibility, note FROM ticket_notes WHERE ticket_id=? ORDER BY id", (tid,))),
            ("Linked CMDB assets", q("SELECT id, name, ip, type, status FROM assets WHERE id=?", (t.get("asset_id") or 0,))),
            ("Linked services", q("SELECT s.id, s.name, s.tier, s.sla_policy FROM service_links l JOIN services s ON s.id=l.service_id WHERE l.kind='ticket' AND l.ref_id=?", (tid,))),
            ("Linked changes", q("SELECT id, change_key, title, status FROM changes WHERE id=? OR ticket_id=? OR id IN (SELECT change_id FROM ticket_changes WHERE ticket_id=?)", (t.get("change_id") or 0, tid, tid))),
            ("Linked problems", q("SELECT p.id, p.problem_key, p.title, p.status FROM problem_links l JOIN problems p ON p.id=l.problem_id WHERE l.kind='ticket' AND l.ref_id=?", (tid,))),
            ("Audit log (hash-chained)", _audit_for("ticket", tid, [t.get("ticket_key")]))]
    return _pack("INC", t, secs, u)

@router.get("/changes/{cid}/evidence-pack")
def change_evidence(cid: int, u=Depends(user)):
    _staff(u)
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Not found")
    c = dict(c)
    secs = [("CAB approvals", q("SELECT step, group_name, decision, approver, ts, comment FROM change_approvals WHERE change_id=? ORDER BY step", (cid,))),
            ("E-signatures (signed hash chain)", q("SELECT ts, signer, signer_name, decision, meaning, comment, hash FROM esign WHERE kind='change' AND ref=? ORDER BY id", (str(cid),))),
            ("Immutable timeline (itsm_events)", _ev("change", cid)),
            ("Linked CMDB items", q("SELECT i.kind, i.ref_id, i.label FROM change_items i WHERE i.change_id=?", (cid,))),
            ("Linked services", q("SELECT s.id, s.name, s.tier FROM service_links l JOIN services s ON s.id=l.service_id WHERE l.kind='change' AND l.ref_id=?", (cid,))),
            ("Linked incidents", q("SELECT id, ticket_key, title, status FROM tickets WHERE id=? OR change_id=? OR id IN (SELECT ticket_id FROM ticket_changes WHERE change_id=?)", (c.get("ticket_id") or 0, cid, cid))),
            ("Linked problems", q("SELECT id, problem_key, title, status FROM problems WHERE fix_change_id=? OR id IN (SELECT problem_id FROM problem_links WHERE kind='change' AND ref_id=?)", (cid, cid))),
            ("Config drift tied to this change", q("SELECT d.id, a.name, d.ts, d.added, d.removed, d.status FROM cfg_drift d JOIN assets a ON a.id=d.asset_id WHERE d.change_id=?", (cid,))),
            ("Audit log (hash-chained)", _audit_for("change", cid, [c.get("change_key")]))]
    return _pack("CHG", c, secs, u)

# ---------- view as role ----------
def apply_preview(request, u):
    key = request.session.get("preview_role") if hasattr(request, "session") else None
    if not key or not u or not u.get("platform_admin"): return u
    role = dict(PREVIEW_ROLES).get(key)
    if not role: return u
    p = request.url.path or "/"
    if request.method not in ("GET", "HEAD", "OPTIONS") and p != "/preview/exit":
        raise HTTPException(403, f"Read-only preview: you are previewing the UI as {role}. Exit preview to make changes.")
    v = dict(u); v.update(is_platform_admin=False, is_admin=False, platform_admin=0, groups=role, group_list=[role], tenant_admin_orgs=[], is_tenant_admin=False,
                          preview_role=role, preview_key=key, real_admin=True)
    if p != "/preview/exit":
        from . import tenancy as ten
        ten.enforce_module_locks(request, v)
    return v

@router.post("/preview/start")
def preview_start(request: Request, role: str = Form(...), u=Depends(user)):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    if role not in dict(PREVIEW_ROLES): raise HTTPException(400, "Unknown role")
    request.session["preview_role"] = role; audit(u, f"started read-only UI preview as {dict(PREVIEW_ROLES)[role]}")
    return RedirectResponse("/portal" if role == "customer" else "/", 303)

@router.post("/preview/exit")
def preview_exit(request: Request, u=Depends(user)):
    if not (u.get("real_admin") or u.get("is_platform_admin")): raise HTTPException(403, "Not previewing")
    was = request.session.pop("preview_role", None)
    if was: audit(u, f"ended UI preview as {dict(PREVIEW_ROLES).get(was, was)}")
    return RedirectResponse("/", 303)

def hub_for(u, path):
    """Hub tab bar for base.html (registry-driven, app/nav_registry.py)."""
    return _nav.hub_tabs(u, path)

JINJA = {"ui_workspace": workspace, "ui_pins": pins, "ui_hub": hub_for, "ui_preview_roles": PREVIEW_ROLES, "drift_for_diff": drift_for_diff, "drift_changes": linkable_changes}


# ── Pillar 120: Background Worker Job Reliability & Failure Hygiene ───────────

def audit_background_job_reliability(*, top_n: int = 25) -> dict:
    """Audit activity_jobs for failed/errored jobs and stuck running jobs without a finished timestamp."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    stuck_cutoff = (now - timedelta(hours=6)).isoformat()
    try:
        jobs = [dict(r) for r in q("SELECT id, kind, title, status, started, finished, detail FROM activity_jobs ORDER BY id DESC LIMIT 500")]
    except Exception:
        jobs = []
    failed = [j for j in jobs if (j.get("status") or "").lower() in ("failed", "error", "timeout")]
    stuck = [j for j in jobs if (j.get("status") or "").lower() in ("running", "in_progress") and not (j.get("finished") or "").strip() and (j.get("started") or "") < stuck_cutoff]
    findings = []
    for j in failed[:top_n]:
        findings.append({
            "severity": "high",
            "category": "background_job_failed",
            "job_id": j.get("id"),
            "detail": f"Background job #{j.get('id')} ({j.get('kind')}: '{j.get('title')}') ended with status '{j.get('status')}'.",
        })
    for j in stuck[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "background_job_stuck_running",
            "job_id": j.get("id"),
            "detail": f"Background job #{j.get('id')} ({j.get('kind')}: '{j.get('title')}') has been running since {j.get('started')} (>6h).",
        })
    score = 100
    score -= min(50, len(failed) * 15)
    score -= min(40, len(stuck) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.background_job_reliability.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_jobs": len(jobs),
            "failed_jobs": len(failed),
            "stuck_running_jobs": len(stuck),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/background-job-reliability-audit")
def api_background_job_reliability_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_background_job_reliability(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Background Worker Job Reliability & Failure Hygiene ({data['grade']} / {data['score']})",
            f"- Jobs: {sm['total_jobs']} | Failed: {sm['failed_jobs']} | Stuck (>6h): {sm['stuck_running_jobs']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
