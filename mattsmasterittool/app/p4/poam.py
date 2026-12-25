"""Tenant-isolated DoW-style Plan of Action & Milestones (POA&M).

Header + 13 item columns match /workspace/poam_template.xlsx (POA&M + Completed sheets).
Owning technical resource + assigned ISSO (ISSO role / group). XLSX export fills the template.
"""
from __future__ import annotations
import io, csv, re, datetime as dt
from copy import copy
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse, RedirectResponse
from .. import db
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS poam_plans(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  system_name TEXT NOT NULL,
  org_display TEXT,
  date_this TEXT,
  date_last_update TEXT,
  date_original TEXT,
  issm_name TEXT, issm_phone TEXT, issm_email TEXT,
  is_type TEXT, uid TEXT,
  tech_resource TEXT,
  isso_username TEXT,
  grc_system_id INTEGER,
  notes TEXT,
  created TEXT, updated TEXT, created_by TEXT
);
CREATE TABLE IF NOT EXISTS poam_items(
  id INTEGER PRIMARY KEY,
  plan_id INTEGER NOT NULL,
  org_id INTEGER NOT NULL,
  item_key TEXT NOT NULL,
  weakness TEXT,
  security_control TEXT,
  poc TEXT,
  resources TEXT,
  scheduled_completion TEXT,
  milestones TEXT,
  milestone_changes TEXT,
  identified_by TEXT,
  risk_level TEXT,
  est_cost REAL,
  status TEXT DEFAULT 'Ongoing',
  comments TEXT,
  asset_id INTEGER,
  finding_id INTEGER,
  completed_ts TEXT,
  created TEXT, updated TEXT, created_by TEXT
);
CREATE TABLE IF NOT EXISTS poam_milestone_hist(
  id INTEGER PRIMARY KEY,
  item_id INTEGER NOT NULL,
  org_id INTEGER NOT NULL,
  ts TEXT, who TEXT, kind TEXT, text TEXT
);
"""

ITEM_COLS = [
    "Item Identifier", "Weakness or Deficiency", "Security Control", "POC", "Resources Required",
    "Scheduled Completion Date", "Milestones with Completion Dates", "Changes to Milestones",
    "Weakness/ Deficiency Identified by", "Risk Level\n(Low/Med/High)", "Estimated Cost", "Status ", "Comments",
]
STATUSES = ("Planned", "Ongoing", "Delayed", "Completed", "Risk Accepted")
RISKS = ("Low", "Med", "High")
RISK_COLOR = {"Low": "green", "Med": "yellow", "High": "red"}
STATUS_COLOR = {"Completed": "green", "Ongoing": "yellow", "Delayed": "red", "Planned": "blue", "Risk Accepted": "grey"}

TEMPLATE_PATHS = (
    "/workspace/poam_template.xlsx",
    "/opt/mmit/data/poam_template.xlsx",
    "/opt/mmit/app/p4/data/poam_template.xlsx",
)

def q_raw(sql, args=()):
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]

def migrate():
    with db.conn() as c:
        c.executescript(SCHEMA)
    # Ensure org-scoped tables are in ORG_TABLES rewrite cache after add
    ten._tables.clear()

def _can_write(u, oid):
    if u.get("is_platform_admin"): return True
    return ten.can_write_tenant(u, oid)

def _plan_guard(u, pid, write=False):
    p = q("SELECT * FROM poam_plans WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "POA&M not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, p.get("org_id"))
        else: ten.require_org_access(u, p.get("org_id"), write=False)
    return p

def _item_guard(u, iid, write=False):
    it = q("SELECT * FROM poam_items WHERE id=?", (iid,), one=True)
    if not it: raise HTTPException(404, "POA&M item not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, it.get("org_id"))
        else: ten.require_org_access(u, it.get("org_id"), write=False)
    return it

def _isso_candidates(org_id=None):
    """Users who can be assigned as ISSO: org role isso (any/this org) or ISSO group."""
    rows = q_raw("SELECT username, name, groups, COALESCE(platform_admin,0) pa FROM users ORDER BY username")
    out = []
    for u in rows:
        if u["pa"]: continue
        roles = q_raw("SELECT org_id, role FROM org_members WHERE username=?", (u["username"],))
        isso_orgs = {r["org_id"] for r in roles if r["role"] == "isso"}
        has_group = ten.has_exact_group(u["groups"], "ISSO")
        if isso_orgs or has_group:
            out.append({**u, "isso_orgs": sorted(isso_orgs), "has_group": has_group})
    return out

def _validate_isso(username, org_id):
    username = (username or "").strip()
    if not username: return None
    u = q_raw("SELECT username, groups, COALESCE(platform_admin,0) pa FROM users WHERE username=?", (username,))
    if not u: raise HTTPException(400, "ISSO username not found")
    if u[0]["pa"]: raise HTTPException(400, "Global administrators cannot be the assigned ISSO on a tenant POA&M")
    roles = q_raw("SELECT role FROM org_members WHERE username=? AND org_id=?", (username, org_id))
    isso_any = q_raw("SELECT 1 FROM org_members WHERE username=? AND role='isso' LIMIT 1", (username,))
    has_group = ten.has_exact_group(u[0]["groups"], "ISSO")
    if not (roles and roles[0]["role"] == "isso") and not isso_any and not has_group:
        raise HTTPException(400, "User must be an ISSO in MMIT (org role isso or ISSO group) before assignment")
    # Ensure membership on this customer as isso
    if not roles:
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?) ON CONFLICT(username, org_id) DO UPDATE SET role=excluded.role",
           (username, org_id, "isso"))
    elif roles[0]["role"] != "isso":
        # Don't silently escalate non-isso members — require already isso or group-only new membership
        if has_group or isso_any:
            ex("UPDATE org_members SET role='isso' WHERE username=? AND org_id=?", (username, org_id))
        else:
            raise HTTPException(400, "User is a member of this org but not as isso")
    return username

def _next_item_key(plan_id):
    n = q_raw("SELECT COUNT(*) c FROM poam_items WHERE plan_id=?", (plan_id,))[0]["c"] + 1
    return f"POAM-{plan_id}-{n:04d}"

def _touch_plan(pid):
    ex("UPDATE poam_plans SET date_last_update=?, updated=? WHERE id=?", (dt.date.today().isoformat(), now(), pid))

def _hist(item_id, org_id, who, kind, text):
    if not (text or "").strip(): return
    ex("INSERT INTO poam_milestone_hist(item_id,org_id,ts,who,kind,text) VALUES(?,?,?,?,?,?)",
       (item_id, org_id, now(), who, kind, text.strip()))

# ---------- pages ----------
POAM_COLS = [("id", "#", "int"), ("system_name", "System"), ("org_display", "Organization"), ("isso_username", "ISSO"),
             ("tech_resource", "Tech resource"), ("open_n", "Open", "int"), ("done_n", "Completed", "int"), ("updated", "Updated", "datetime")]

@router.get("/poam", response_class=HTMLResponse)
def poam_list(request: Request, u=Depends(user), msg: str = ""):
    require(u, "ISSO", "Admin", "Network", "Server", "Finance")
    from .. import listview
    base = ("SELECT p.id, p.system_name, COALESCE(p.org_display, CAST(p.org_id AS TEXT)) org_display, p.org_id, "
            "COALESCE(p.isso_username,'') isso_username, COALESCE(p.tech_resource,'') tech_resource, "
            "(SELECT COUNT(*) FROM poam_items i WHERE i.plan_id=p.id AND i.status!='Completed') open_n, "
            "(SELECT COUNT(*) FROM poam_items i WHERE i.plan_id=p.id AND i.status='Completed') done_n, "
            "COALESCE(p.date_last_update, p.updated, '') updated "
            "FROM poam_plans p")
    L = listview.build(request, base, [], POAM_COLS, "id", "desc", me=u["username"])
    return render(request, "poam_list.html", u, L=L, plans=L["rows"], msg=msg,
                  orgs=ten.writable_orgs(u) if not u.get("is_platform_admin") else q_raw("SELECT id,name FROM orgs ORDER BY name"),
                  can_write=bool(ten.writable_orgs(u)) or u.get("is_platform_admin"),
                  issos=_isso_candidates(), systems=q("SELECT id,name,org_id FROM grc_systems ORDER BY name"))

@router.post("/poam/new")
def poam_new(u=Depends(user), org_id: str = Form(...), system_name: str = Form(...), org_display: str = Form(""),
             tech_resource: str = Form(""), isso_username: str = Form(""), grc_system_id: str = Form(""),
             issm_name: str = Form(""), issm_phone: str = Form(""), issm_email: str = Form(""),
             is_type: str = Form(""), uid: str = Form("")):
    require(u, "ISSO", "Admin", "Network", "Server")
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
        if oid is None: raise HTTPException(400, "Organization required")
    else:
        oid = ten.require_create_org(u, org_id)
    if not _can_write(u, oid): raise HTTPException(403, "Read-only")
    name = system_name.strip()
    if len(name) < 2: return go("/poam", "System name required")
    isso = _validate_isso(isso_username, oid) if isso_username.strip() else None
    gsid = int(grc_system_id) if grc_system_id.strip().isdigit() else None
    if gsid:
        gs = q("SELECT id, org_id, name FROM grc_systems WHERE id=?", (gsid,), one=True)
        if not gs: raise HTTPException(404, "GRC system not found")
        if gs.get("org_id") not in (None, oid) and not u.get("is_platform_admin"):
            raise HTTPException(400, "GRC system must belong to the same organization")
        if not name: name = gs["name"]
    today = dt.date.today().isoformat()
    org_name = org_display.strip() or (q_raw("SELECT name FROM orgs WHERE id=?", (oid,))[0]["name"] if oid else "")
    pid = ex("INSERT INTO poam_plans(org_id,system_name,org_display,date_this,date_last_update,date_original,"
             "issm_name,issm_phone,issm_email,is_type,uid,tech_resource,isso_username,grc_system_id,created,updated,created_by) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (oid, name, org_name, today, today, today, issm_name, issm_phone, issm_email, is_type, uid,
              tech_resource.strip(), isso, gsid, now(), now(), u["username"]))
    audit(u, f"poam plan {pid} created org={oid} system={name}")
    return RedirectResponse(f"/poam/{pid}?msg=POA%26M+created", 303)

@router.get("/poam/{pid}", response_class=HTMLResponse)
def poam_detail(request: Request, pid: int, u=Depends(user), msg: str = "", tab: str = "open"):
    require(u, "ISSO", "Admin", "Network", "Server", "Finance")
    p = _plan_guard(u, pid, write=False)
    open_items = q("SELECT * FROM poam_items WHERE plan_id=? AND status!='Completed' ORDER BY id", (pid,))
    done_items = q("SELECT * FROM poam_items WHERE plan_id=? AND status='Completed' ORDER BY completed_ts DESC, id", (pid,))
    for it in open_items + done_items:
        it["risk_color"] = RISK_COLOR.get(it.get("risk_level") or "", "grey")
        it["status_color"] = STATUS_COLOR.get(it.get("status") or "", "grey")
        if it.get("asset_id"):
            a = q("SELECT id,name FROM assets WHERE id=?", (it["asset_id"],), one=True)
            it["asset_name"] = a["name"] if a else None
    hist = q("SELECT * FROM poam_milestone_hist WHERE item_id IN (SELECT id FROM poam_items WHERE plan_id=?) ORDER BY id DESC LIMIT 100", (pid,))
    findings = q("SELECT f.id, f.title, f.severity, f.status, f.asset_id, a.name aname FROM findings f "
                 "LEFT JOIN assets a ON a.id=f.asset_id WHERE f.status IN ('Open','Pending Verification') ORDER BY f.id DESC LIMIT 100")
    assets = q("SELECT id,name FROM assets ORDER BY name")
    return render(request, "poam_detail.html", u, p=p, open_items=open_items, done_items=done_items, hist=hist,
                  msg=msg, tab=tab, statuses=STATUSES, risks=RISKS, findings=findings, assets=assets,
                  can_write=_can_write(u, p["org_id"]) or u.get("is_platform_admin"),
                  issos=_isso_candidates(p["org_id"]), RISK_COLOR=RISK_COLOR, STATUS_COLOR=STATUS_COLOR)

@router.post("/poam/{pid}/meta")
def poam_meta(pid: int, u=Depends(user), system_name: str = Form(...), org_display: str = Form(""),
              tech_resource: str = Form(""), isso_username: str = Form(""),
              issm_name: str = Form(""), issm_phone: str = Form(""), issm_email: str = Form(""),
              is_type: str = Form(""), uid: str = Form(""), date_original: str = Form("")):
    require(u, "ISSO", "Admin", "Network", "Server")
    p = _plan_guard(u, pid, write=True)
    isso = _validate_isso(isso_username, p["org_id"]) if isso_username.strip() else None
    ex("UPDATE poam_plans SET system_name=?, org_display=?, tech_resource=?, isso_username=?, issm_name=?, issm_phone=?, "
       "issm_email=?, is_type=?, uid=?, date_original=?, date_last_update=?, updated=? WHERE id=?",
       (system_name.strip(), org_display, tech_resource.strip(), isso, issm_name, issm_phone, issm_email,
        is_type, uid, date_original or p["date_original"], dt.date.today().isoformat(), now(), pid))
    audit(u, f"poam plan {pid} meta updated")
    return go(f"/poam/{pid}", "Header saved")

@router.post("/poam/{pid}/items")
def poam_add_item(pid: int, u=Depends(user), weakness: str = Form(...), security_control: str = Form(""),
                  poc: str = Form(""), resources: str = Form(""), scheduled_completion: str = Form(""),
                  milestones: str = Form(""), identified_by: str = Form(""), risk_level: str = Form("Med"),
                  est_cost: str = Form(""), status: str = Form("Ongoing"), comments: str = Form(""),
                  asset_id: str = Form(""), finding_id: str = Form(""), item_key: str = Form("")):
    require(u, "ISSO", "Admin", "Network", "Server")
    p = _plan_guard(u, pid, write=True)
    if not weakness.strip(): return go(f"/poam/{pid}", "Weakness required")
    rl = risk_level if risk_level in RISKS else "Med"
    st = status if status in STATUSES and status != "Completed" else "Ongoing"
    aid = int(asset_id) if asset_id.strip().isdigit() else None
    fid = int(finding_id) if finding_id.strip().isdigit() else None
    if aid:
        a = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
        if not a: raise HTTPException(404, "Asset not found")
        if a.get("org_id") not in (None, p["org_id"]) and not u.get("is_platform_admin"):
            raise HTTPException(400, "Asset must be in the same organization")
    if fid:
        f = q("SELECT id, title, asset_id, severity, source, ref FROM findings WHERE id=?", (fid,), one=True)
        if not f: raise HTTPException(404, "Finding not found")
        if not weakness.strip(): weakness = f["title"]
        if not identified_by: identified_by = f"{f.get('source') or 'finding'} #{fid}"
        if not security_control and f.get("ref"): security_control = f["ref"]
        if not aid and f.get("asset_id"): aid = f["asset_id"]
        if rl == "Med" and f.get("severity"):
            rl = {"Critical": "High", "High": "High", "Medium": "Med", "Moderate": "Med", "Low": "Low"}.get(f["severity"], "Med")
    key = item_key.strip() or _next_item_key(pid)
    cost = float(est_cost.replace(",", "").replace("$", "") or 0) if est_cost.strip() else None
    iid = ex("INSERT INTO poam_items(plan_id,org_id,item_key,weakness,security_control,poc,resources,scheduled_completion,"
             "milestones,milestone_changes,identified_by,risk_level,est_cost,status,comments,asset_id,finding_id,created,updated,created_by) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (pid, p["org_id"], key, weakness.strip(), security_control, poc, resources, scheduled_completion,
              milestones, "", identified_by, rl, cost, st, comments, aid, fid, now(), now(), u["username"]))
    if milestones.strip():
        _hist(iid, p["org_id"], u["username"], "milestone", milestones.strip())
    _touch_plan(pid)
    audit(u, f"poam item {iid} ({key}) added plan={pid}")
    return go(f"/poam/{pid}", f"Item {key} added")

@router.post("/poam/items/{iid}/update")
def poam_update_item(iid: int, u=Depends(user), weakness: str = Form(...), security_control: str = Form(""),
                     poc: str = Form(""), resources: str = Form(""), scheduled_completion: str = Form(""),
                     milestones: str = Form(""), milestone_changes: str = Form(""), identified_by: str = Form(""),
                     risk_level: str = Form("Med"), est_cost: str = Form(""), status: str = Form("Ongoing"),
                     comments: str = Form(""), asset_id: str = Form("")):
    require(u, "ISSO", "Admin", "Network", "Server")
    it = _item_guard(u, iid, write=True)
    if it["status"] == "Completed":
        return go(f"/poam/{it['plan_id']}?tab=done", "Completed items are read-only here — use Reopen on the Completed tab to move back to open with history")
    rl = risk_level if risk_level in RISKS else it["risk_level"]
    st = status if status in STATUSES else it["status"]
    aid = int(asset_id) if asset_id.strip().isdigit() else None
    cost = float(est_cost.replace(",", "").replace("$", "") or 0) if est_cost.strip() else it.get("est_cost")
    old_m, old_c = it.get("milestones") or "", it.get("milestone_changes") or ""
    ex("UPDATE poam_items SET weakness=?, security_control=?, poc=?, resources=?, scheduled_completion=?, milestones=?, "
       "milestone_changes=?, identified_by=?, risk_level=?, est_cost=?, status=?, comments=?, asset_id=?, updated=? WHERE id=?",
       (weakness, security_control, poc, resources, scheduled_completion, milestones, milestone_changes, identified_by,
        rl, cost, st, comments, aid, now(), iid))
    if milestones.strip() and milestones.strip() != old_m.strip():
        _hist(iid, it["org_id"], u["username"], "milestone", milestones.strip())
    if milestone_changes.strip() and milestone_changes.strip() != old_c.strip():
        _hist(iid, it["org_id"], u["username"], "change", milestone_changes.strip())
    if st == "Completed":
        return _complete_item(u, it)
    _touch_plan(it["plan_id"])
    audit(u, f"poam item {iid} updated")
    return go(f"/poam/{it['plan_id']}", "Item updated")

def _complete_item(u, it):
    today = dt.date.today().isoformat()
    st = it["status"] if it["status"] == "Completed" else "Completed"
    comments = (it.get("comments") or "")
    if "Completed" not in (it.get("status") or ""):
        comments = (comments + f"\nCompleted {today}").strip()
    ex("UPDATE poam_items SET status='Completed', completed_ts=?, comments=?, updated=? WHERE id=?",
       (now(), comments, now(), it["id"]))
    _hist(it["id"], it["org_id"], u["username"], "status", f"Completed {today}")
    _touch_plan(it["plan_id"])
    audit(u, f"poam item {it['id']} completed plan={it['plan_id']}")
    return RedirectResponse(f"/poam/{it['plan_id']}?tab=done&msg=Item+moved+to+Completed", 303)

@router.post("/poam/items/{iid}/complete")
def poam_complete(iid: int, u=Depends(user)):
    require(u, "ISSO", "Admin", "Network", "Server")
    it = _item_guard(u, iid, write=True)
    if it["status"] == "Completed":
        return go(f"/poam/{it['plan_id']}?tab=done", "Already completed")
    return _complete_item(u, it)


@router.post("/poam/items/{iid}/reopen")
def poam_reopen(iid: int, u=Depends(user), reason: str = Form(""), status: str = Form("Ongoing")):
    """Move a Completed item back to an open status; write milestone history. Tenant write required."""
    require(u, "ISSO", "Admin", "Network", "Server")
    it = _item_guard(u, iid, write=True)
    if it["status"] != "Completed":
        return go(f"/poam/{it['plan_id']}", "Item is not completed")
    st = status if status in STATUSES and status != "Completed" else "Ongoing"
    note = (reason or "").strip() or "Reopened"
    today = now()[:10]
    ex("UPDATE poam_items SET status=?, completed_ts=NULL, updated=?, comments=CASE WHEN comments IS NULL OR comments='' THEN ? ELSE comments || char(10) || ? END WHERE id=?",
       (st, now(), f"Reopened {today}: {note}", f"Reopened {today}: {note}", iid))
    _hist(iid, it["org_id"], u["username"], "status", f"Reopened → {st}: {note}")
    _touch_plan(it["plan_id"])
    audit(u, f"poam item {iid} reopened plan={it['plan_id']} → {st}")
    return go(f"/poam/{it['plan_id']}?tab=open", f"Item #{iid} reopened as {st}")

@router.post("/poam/items/{iid}/milestone")
def poam_milestone(iid: int, u=Depends(user), kind: str = Form("milestone"), text: str = Form(...)):
    require(u, "ISSO", "Admin", "Network", "Server")
    it = _item_guard(u, iid, write=True)
    if it["status"] == "Completed": raise HTTPException(400, "Completed items are locked")
    kind = "change" if kind == "change" else "milestone"
    _hist(iid, it["org_id"], u["username"], kind, text)
    if kind == "milestone":
        new = ((it.get("milestones") or "") + ("\n" if it.get("milestones") else "") + text.strip()).strip()
        ex("UPDATE poam_items SET milestones=?, updated=? WHERE id=?", (new, now(), iid))
    else:
        new = ((it.get("milestone_changes") or "") + ("\n" if it.get("milestone_changes") else "") + text.strip()).strip()
        ex("UPDATE poam_items SET milestone_changes=?, updated=? WHERE id=?", (new, now(), iid))
    _touch_plan(it["plan_id"])
    audit(u, f"poam item {iid} {kind} appended")
    return go(f"/poam/{it['plan_id']}", "Milestone history updated")

def _item_row(it):
    cost = it.get("est_cost")
    return [
        it.get("item_key") or "",
        it.get("weakness") or "",
        it.get("security_control") or "",
        it.get("poc") or "",
        it.get("resources") or "",
        it.get("scheduled_completion") or "",
        it.get("milestones") or "",
        it.get("milestone_changes") or "",
        it.get("identified_by") or "",
        it.get("risk_level") or "",
        ("" if cost is None else cost),
        (it.get("status") or "") + (f" {str(it.get('completed_ts') or '')[:10]}" if it.get("status") == "Completed" and it.get("completed_ts") else ""),
        it.get("comments") or "",
    ]

def _find_template():
    import os
    for p in TEMPLATE_PATHS:
        if os.path.isfile(p): return p
    # bundled next to module
    here = os.path.join(os.path.dirname(__file__), "data", "poam_template.xlsx")
    if os.path.isfile(here): return here
    return None


def _set_cell(ws, row, col, value):
    """Write value, targeting the top-left of a merge if (row,col) is covered."""
    from openpyxl.cell.cell import MergedCell
    cell = ws.cell(row, col)
    if isinstance(cell, MergedCell):
        for m in ws.merged_cells.ranges:
            if cell.coordinate in m:
                ws.cell(m.min_row, m.min_col).value = value
                return
    else:
        cell.value = value

def _clear_row(ws, row, cols=13):
    from openpyxl.cell.cell import MergedCell
    for c in range(1, cols + 1):
        cell = ws.cell(row, c)
        if isinstance(cell, MergedCell):
            continue
        cell.value = None

def export_xlsx(plan_id):
    """Fill DoW template sheets POA&M + Completed POA&M items."""
    from openpyxl import load_workbook, Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    p = q("SELECT * FROM poam_plans WHERE id=?", (plan_id,), one=True)
    if not p: raise HTTPException(404)
    open_items = q("SELECT * FROM poam_items WHERE plan_id=? AND status!='Completed' ORDER BY id", (plan_id,))
    done_items = q("SELECT * FROM poam_items WHERE plan_id=? AND status='Completed' ORDER BY id", (plan_id,))
    tpl = _find_template()
    if tpl:
        wb = load_workbook(tpl)
        ws = wb["POA&M"]
        # Template merges: C3:D5 (system/org value block), C8:D10 (ISSM contact), H3:I5 / H8:I11.
        # Labels sit in B/F; write values into merge masters / free G column dates.
        sys_org = (p["system_name"] or "")
        if p.get("org_display"):
            sys_org = f"{sys_org}\n{p['org_display']}"
        _set_cell(ws, 3, 3, sys_org)
        _set_cell(ws, 3, 7, p.get("date_this") or "")
        _set_cell(ws, 4, 7, p.get("date_last_update") or "")
        _set_cell(ws, 5, 7, p.get("date_original") or "")
        issm = " / ".join(x for x in (p.get("issm_name"), p.get("issm_phone"), p.get("issm_email")) if x)
        _set_cell(ws, 8, 3, issm)
        _set_cell(ws, 8, 7, p.get("is_type") or "")
        _set_cell(ws, 9, 7, p.get("uid") or "")
        _set_cell(ws, 12, 2, "Owning technical resource")
        _set_cell(ws, 12, 3, p.get("tech_resource") or "")
        _set_cell(ws, 12, 6, "Assigned ISSO")
        _set_cell(ws, 12, 7, p.get("isso_username") or "")
        start = 14
        for r in range(start, max(ws.max_row, start) + 1):
            _clear_row(ws, r)
        for i, it in enumerate(open_items):
            for c, v in enumerate(_item_row(it), 1):
                _set_cell(ws, start + i, c, v)
                cell = ws.cell(start + i, c)
                from openpyxl.cell.cell import MergedCell
                if isinstance(cell, MergedCell):
                    continue
                if c == 10:
                    cell.fill = PatternFill("solid", fgColor={"High": "FECACA", "Med": "FDE68A", "Low": "BBF7D0"}.get(str(v), "FFFFFF"))
                if c == 12:
                    cell.fill = PatternFill("solid", fgColor={"Delayed": "FECACA", "Ongoing": "FDE68A", "Planned": "BFDBFE", "Completed": "BBF7D0"}.get((str(v).split() or [""])[0], "FFFFFF"))
        wc = wb["Completed POA&M items"]
        _set_cell(wc, 1, 3, p["system_name"] or "")
        # org label is B2; value uses merge C1:D3 master at C1 — keep system there; put org on B3 area via C1 already has system
        # Put org display into B3's adjacent if free — use row 3 col 3 if not merged leftover
        for r in range(6, max(wc.max_row, 6) + 1):
            _clear_row(wc, r)
        for i, it in enumerate(done_items):
            for c, v in enumerate(_item_row(it), 1):
                _set_cell(wc, 6 + i, c, v)
        buf = io.BytesIO(); wb.save(buf); return buf.getvalue()
    # Fallback minimal workbook if template missing
    wb = Workbook(); ws = wb.active; ws.title = "POA&M"
    ws.append(["System", p["system_name"], "Org", p.get("org_display"), "ISSO", p.get("isso_username"), "Tech", p.get("tech_resource")])
    ws.append(ITEM_COLS)
    for it in open_items: ws.append(_item_row(it))
    wc = wb.create_sheet("Completed POA&M items"); wc.append(ITEM_COLS)
    for it in done_items: wc.append(_item_row(it))
    buf = io.BytesIO(); wb.save(buf); return buf.getvalue()

def export_csv(plan_id, completed=False):
    p = q("SELECT * FROM poam_plans WHERE id=?", (plan_id,), one=True)
    if not p: raise HTTPException(404)
    if completed:
        items = q("SELECT * FROM poam_items WHERE plan_id=? AND status='Completed' ORDER BY id", (plan_id,))
    else:
        items = q("SELECT * FROM poam_items WHERE plan_id=? AND status!='Completed' ORDER BY id", (plan_id,))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["System", p["system_name"], "Organization", p.get("org_display"), "ISSO", p.get("isso_username"),
                "Tech resource", p.get("tech_resource"), "Date", p.get("date_this")])
    w.writerow([c.replace("\n", " ").strip() for c in ITEM_COLS])
    for it in items: w.writerow(_item_row(it))
    return buf.getvalue().encode()

@router.get("/poam/{pid}/export.xlsx")
def poam_xlsx(pid: int, u=Depends(user)):
    require(u, "ISSO", "Admin", "Network", "Server", "Finance")
    p = _plan_guard(u, pid, write=False)
    data = export_xlsx(pid)
    audit(u, f"poam plan {pid} exported xlsx")
    return StreamingResponse(io.BytesIO(data), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f'attachment; filename="POAM-{p["id"]}-{(p["system_name"] or "system")[:40].replace(" ","_")}.xlsx"'})

@router.get("/poam/{pid}/export.csv")
def poam_csv(pid: int, u=Depends(user), completed: int = 0):
    require(u, "ISSO", "Admin", "Network", "Server", "Finance")
    p = _plan_guard(u, pid, write=False)
    data = export_csv(pid, completed=bool(completed))
    audit(u, f"poam plan {pid} exported csv completed={completed}")
    return StreamingResponse(io.BytesIO(data), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="POAM-{p["id"]}{"-completed" if completed else ""}.csv"'})


# ── Pillar 158: POA&M Plan & Milestone Slippage Governance ─────────────────
def audit_poam_milestone_slippage() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    now_dt = datetime.now(timezone.utc)
    today = now_dt.strftime("%Y-%m-%d")
    cutoff_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
    findings = []

    try:
        plans = _q("SELECT id, system_name, date_last_update, issm_name, issm_email FROM poam_plans")
    except Exception:
        plans = []
    try:
        items = _q("SELECT id, plan_id, item_key, security_control, poc, scheduled_completion, risk_level, status FROM poam_items")
    except Exception:
        items = []

    closed_states = {"completed", "closed", "resolved", "mitigated", "done"}
    open_items = [i for i in items if str(i.get("status") or "Ongoing").strip().lower() not in closed_states]
    overdue_high = []
    overdue_other = []
    missing_poc = []
    missing_due = []

    for i in open_items:
        due = str(i.get("scheduled_completion") or "").strip()
        risk = str(i.get("risk_level") or "").strip().lower()
        if not str(i.get("poc") or "").strip():
            missing_poc.append(i)
        if not due:
            missing_due.append(i)
        elif len(due) >= 10 and due[:10] < today:
            if risk in ("critical", "high", "very high"):
                overdue_high.append(i)
            else:
                overdue_other.append(i)

    stale_plans = [p for p in plans if not str(p.get("date_last_update") or "") or str(p.get("date_last_update") or "")[:10] < cutoff_30d]
    no_issm_plans = [p for p in plans if not str(p.get("issm_name") or "").strip() or not str(p.get("issm_email") or "").strip()]

    if overdue_high:
        findings.append({
            "id": "POAM-001", "severity": "critical",
            "title": f"{len(overdue_high)} High/Critical POA&M items are past scheduled completion",
            "detail": f"Overdue keys: {', '.join(str(i.get('item_key') or i.get('id')) for i in overdue_high[:5])}",
            "recommendation": "Escalate overdue High/Critical POA&M items to the AO/ISSM and document approved deviation requests.",
        })
    if overdue_other:
        findings.append({
            "id": "POAM-002", "severity": "high",
            "title": f"{len(overdue_other)} Moderate/Low POA&M items are past scheduled completion",
            "detail": f"Overdue keys: {', '.join(str(i.get('item_key') or i.get('id')) for i in overdue_other[:5])}",
            "recommendation": "Update milestone schedules or close remediated POA&M items with evidence.",
        })
    if missing_due or missing_poc:
        findings.append({
            "id": "POAM-003", "severity": "medium",
            "title": f"{len(missing_due)} open POA&M items lack due dates and {len(missing_poc)} lack an assigned POC",
            "detail": "Incomplete POA&M records fail FedRAMP ConMon monthly submission checks.",
            "recommendation": "Assign an accountable POC and target completion date to every open POA&M item.",
        })
    if stale_plans:
        findings.append({
            "id": "POAM-004", "severity": "medium",
            "title": f"{len(stale_plans)} POA&M plans have not been updated in over 30 days",
            "detail": f"Systems: {', '.join(str(p.get('system_name') or p.get('id')) for p in stale_plans[:5])}",
            "recommendation": "Perform monthly POA&M review and refresh date_last_update per FedRAMP ConMon cadence.",
        })
    if no_issm_plans:
        findings.append({
            "id": "POAM-005", "severity": "low",
            "title": f"{len(no_issm_plans)} POA&M plans are missing ISSM name or email",
            "detail": f"Systems: {', '.join(str(p.get('system_name') or p.get('id')) for p in no_issm_plans[:5])}",
            "recommendation": "Populate ISSM contact fields on all active system POA&M plans.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "poam_milestone_slippage",
        "title": "POA&M Plan & Milestone Slippage Governance",
        "framework": "FedRAMP CA-5 / NIST PM-4 / CMMC CA.L2-3.12.2",
        "score": score, "grade": grade,
        "summary": {
            "plans": len(plans),
            "open_items": len(open_items),
            "overdue_high_critical": len(overdue_high),
            "overdue_other": len(overdue_other),
            "missing_due_date": len(missing_due),
            "missing_poc": len(missing_poc),
            "stale_plans": len(stale_plans),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_poam_slippage_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. All POA&M plans and milestones are on track.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/poam-milestone-slippage-audit")
def api_poam_milestone_slippage_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_poam_milestone_slippage()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_poam_slippage_md(res), media_type="text/markdown")
    return JSONResponse(res)
