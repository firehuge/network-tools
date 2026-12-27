"""Enterprise Project Management (ISO/IEC 20000-1:2018 clause 8.5.2, ITIL Version 5 digital product & service lifecycle).

Upgrades /projects (existing projects, RACI, time entries and MS Project export keep working): WBS hierarchy (parent phases +
nested subtasks, edit / delete), status (Backlog / To Do / In Progress / Blocked / Done), finish-to-start dependencies with cycle
prevention and critical path (pm_sched), Kanban board, offline interactive Gantt (static/gantt.js), RAID log, milestones and
e-signed stage gates, schedule baselines + variance, live MMIT links (CMDB, flows, topology, hardening, patching, changes,
tickets, PR/PO, decommissioning) with readiness chips, built-in IT templates, 4-audience status reports and an e-signed
customer acceptance sign-off in the self-service portal. Every mutation writes the audit log + append-only pm_events."""
import json, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit, require
from .. import nav as _nav
from ..main_p2 import go
from . import tenancy as ten
from . import pm_sched as S

router = APIRouter()
EDIT = ("PM", "Network", "Server", "ISSO")
STATUSES = ["Backlog", "To Do", "In Progress", "Blocked", "Done"]
TYPES = ["gate", "milestone", "task"]
PHASES = ["Initiating", "Planning", "Executing", "Monitoring and Controlling", "Closing"]
RAID_KINDS = ["Assumption", "Dependency", "Issue", "Risk"]
RAID_STATUS = ["Accepted", "Closed", "Mitigating", "Open", "Validated"]
GATE_STATUS = ["Failed", "Passed", "Waived"]
AUDIENCES = [("customer", "Customer"), ("engineering", "Engineering"), ("finance", "Finance"), ("pm", "Project manager")]
TABS = [("wbs", "WBS / List"), ("board", "Board"), ("gantt", "Gantt"), ("gates", "Milestones & gates"), ("links", "MMIT links"), ("raci", "RACI & time"), ("raid", "RAID log"), ("reports", "Reports")]
LINK_KINDS = [("asset", "CMDB asset"), ("change", "Change (CHG)"), ("decom", "Decommission (asset)"), ("fin_order", "Purchase order (PO)"), ("fin_request", "Purchase request (PR)"),
              ("flows", "Flows throughput (asset)"), ("harden", "Hardening (asset)"), ("patch", "Network patch plan"), ("ticket", "Ticket (INC / REQ)"), ("topology", "Topology (asset)")]

SCHEMA = """
CREATE TABLE IF NOT EXISTS pm_deps(id INTEGER PRIMARY KEY, project_id INTEGER, pred_id INTEGER NOT NULL, succ_id INTEGER NOT NULL, dep_type TEXT DEFAULT 'FS', lag_days REAL DEFAULT 0, UNIQUE(pred_id, succ_id));
CREATE TABLE IF NOT EXISTS pm_baselines(id INTEGER PRIMARY KEY, project_id INTEGER, n INTEGER, ts TEXT, who TEXT, note TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS pm_gates(task_id INTEGER PRIMARY KEY, project_id INTEGER, kind TEXT DEFAULT 'stage', criteria TEXT, status TEXT DEFAULT 'Open',
  signed_by TEXT, esign_id INTEGER, ts TEXT, comment TEXT, customer_signoff INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS pm_raid(id INTEGER PRIMARY KEY, project_id INTEGER, kind TEXT, title TEXT, description TEXT, owner TEXT, status TEXT DEFAULT 'Open',
  probability INTEGER DEFAULT 3, impact INTEGER DEFAULT 3, score INTEGER, mitigation TEXT, due TEXT, task_id INTEGER, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS pm_links(id INTEGER PRIMARY KEY, project_id INTEGER, task_id INTEGER, kind TEXT, ref_id INTEGER, note TEXT, who TEXT, ts TEXT, UNIQUE(project_id, task_id, kind, ref_id));
CREATE TABLE IF NOT EXISTS pm_events(id INTEGER PRIMARY KEY, project_id INTEGER, ts TEXT, actor TEXT, action TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_pm_deps_p ON pm_deps(project_id);
CREATE INDEX IF NOT EXISTS ix_pm_links_p ON pm_links(project_id);
"""
COLS = {"projects": [("kind", "TEXT DEFAULT 'project'"), ("phase", "TEXT DEFAULT 'Planning'"), ("sponsor", "TEXT"), ("budget_total", "REAL"), ("template", "TEXT"),
                     ("opp_id", "INTEGER"), ("customer_visible", "INTEGER DEFAULT 0"), ("health_override", "TEXT"), ("closed_ts", "TEXT"), ("created", "TEXT"), ("created_by", "TEXT")],
        "tasks": [("parent_id", "INTEGER"), ("sort", "INTEGER"), ("type", "TEXT DEFAULT 'task'"), ("status", "TEXT"), ("description", "TEXT"), ("blocked_reason", "TEXT"),
                  ("baseline_start", "TEXT"), ("baseline_finish", "TEXT"), ("customer_visible", "INTEGER DEFAULT 0"), ("live_check", "TEXT"), ("role", "TEXT")]}

def migrate():
    """Idempotent: CREATE IF NOT EXISTS, guarded ADD COLUMN, append-only pm_events, legacy status + parent_id backfill (no data loss)."""
    with conn() as c:
        c.executescript(SCHEMA)
        for t, cols in COLS.items():
            have = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            if not have: continue
            for col, typ in cols:
                if col not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {typ}")
        c.execute("CREATE TRIGGER IF NOT EXISTS pm_events_no_upd BEFORE UPDATE ON pm_events BEGIN SELECT RAISE(ABORT, 'pm_events is append-only'); END")
        c.execute("CREATE TRIGGER IF NOT EXISTS pm_events_no_del BEFORE DELETE ON pm_events BEGIN SELECT RAISE(ABORT, 'pm_events is append-only'); END")
        c.execute("UPDATE tasks SET status=CASE WHEN COALESCE(pct,0)>=100 THEN 'Done' WHEN COALESCE(pct,0)>0 THEN 'In Progress' ELSE 'To Do' END WHERE status IS NULL")
        c.execute("UPDATE tasks SET type='task' WHERE type IS NULL")
        rows = c.execute("SELECT id, project_id, wbs FROM tasks WHERE parent_id IS NULL AND wbs LIKE '%.%'").fetchall()
        for tid, pid, w in rows:
            par = c.execute("SELECT id FROM tasks WHERE project_id=? AND wbs=?", (pid, w.rsplit(".", 1)[0])).fetchone()
            if par: c.execute("UPDATE tasks SET parent_id=? WHERE id=?", (par[0], tid))

# ---------- helpers ----------
def event(pid, who, action, detail=""):
    ex("INSERT INTO pm_events(project_id, ts, actor, action, detail) VALUES(?,?,?,?,?)", (pid, now(), who, action, (detail or "")[:500]))
def log(u, pid, action, detail=""):
    event(pid, u["username"], action, detail); audit(u, f"project #{pid} {action} {detail}"[:400])

def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
def guard(u, pid, write=False):
    _staff(u)
    from ..main_p2 import _project_guard
    if write: require(u, *EDIT)
    return _project_guard(u, pid, write=write)
def _task(tid):
    t = q("SELECT * FROM tasks WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404, "Task not found")
    return t
def _date(s):
    s = (s or "").strip()
    if not s: return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")
def wants_json(request): return "application/json" in (request.headers.get("accept") or "")

def tasks_of(pid):
    """Tasks in WBS order with derived wbs (from parent_id + sort), depth, children flag, actual hours."""
    rows = q("SELECT t.*, COALESCE((SELECT SUM(hours) FROM time_entries WHERE task_id=t.id),0) actual FROM tasks t WHERE project_id=?", (pid,))
    from ..main_p2 import _wbs_key
    by = {r["id"]: r for r in rows}; kids = {}
    for r in rows:
        p = r.get("parent_id") if r.get("parent_id") in by else None
        kids.setdefault(p, []).append(r)
    out = []
    def walk(p, depth):
        for r in sorted(kids.get(p, []), key=lambda x: (x.get("sort") if x.get("sort") is not None else 10**6, _wbs_key(x["wbs"]), x["id"])):
            r["depth"] = depth; r["summary"] = bool(kids.get(r["id"])); out.append(r); walk(r["id"], depth + 1)
    walk(None, 0)
    for r in out:   # summary roll-up: dates and hours-weighted % complete
        if r["summary"]:
            d = [x for x in out if _desc(by, x, r["id"])]
            st = [x["start"] for x in d if x["start"]]; fi = [x["finish"] for x in d if x["finish"]]
            if st: r["start"] = min(st)
            if fi: r["finish"] = max(fi)
            leaf = [x for x in d if not kids.get(x["id"])]; est = sum(x["est_hours"] or 0 for x in leaf)
            r["pct"] = round(sum((x["pct"] or 0) * (x["est_hours"] or 0) for x in leaf) / est) if est else round(sum(x["pct"] or 0 for x in leaf) / max(len(leaf), 1))
    return out
def _desc(by, x, anc):
    p = x.get("parent_id"); seen = set()
    while p and p not in seen:
        if p == anc: return True
        seen.add(p); p = (by.get(p) or {}).get("parent_id")
    return False

def renumber(pid):
    """Derive dotted WBS from hierarchy + sort (display / MS Project export key)."""
    rows = q("SELECT id, parent_id, sort, wbs FROM tasks WHERE project_id=?", (pid,)); ids = {r["id"] for r in rows}; kids = {}
    from ..main_p2 import _wbs_key
    for r in rows: kids.setdefault(r["parent_id"] if r["parent_id"] in ids else None, []).append(r)
    with conn() as c:
        def walk(p, prefix):
            for i, r in enumerate(sorted(kids.get(p, []), key=lambda x: (x["sort"] if x["sort"] is not None else 10**6, _wbs_key(x["wbs"]), x["id"])), 1):
                w = f"{prefix}{i}"; c.execute("UPDATE tasks SET wbs=?, sort=? WHERE id=?", (w, i, r["id"])); walk(r["id"], w + ".")
        walk(None, "")

def deps_of(pid): return q("SELECT d.*, a.wbs pwbs, a.name pname, b.wbs swbs, b.name sname FROM pm_deps d JOIN tasks a ON a.id=d.pred_id JOIN tasks b ON b.id=d.succ_id WHERE d.project_id=? ORDER BY d.id", (pid,))

def sched(pid, ts=None):
    ts = ts if ts is not None else tasks_of(pid)
    return S.schedule([t for t in ts if not t["summary"]], [(d["pred_id"], d["succ_id"], d["lag_days"] or 0) for d in deps_of(pid)])

def set_status(tid, status, pct=None):
    if status not in STATUSES: raise HTTPException(400, "Unknown status")
    t = _task(tid)
    if pct is None: pct = 100 if status == "Done" else (t["pct"] if status != "To Do" and (t["pct"] or 0) < 100 else (0 if status in ("To Do", "Backlog") and (t["pct"] or 0) >= 100 else t["pct"]))
    ex("UPDATE tasks SET status=?, pct=? WHERE id=?", (status, pct or 0, tid))

# ---------- live MMIT links ----------
OKS = {"change": {"Approved", "Scheduled", "Implementing", "In Progress", "Completed", "Closed"}, "fin_order": {"Received", "Closed"}, "fin_request": {"Approved", "Ordered", "Partially received", "Received", "Closed"},
       "ticket": {"Resolved", "Closed"}, "patch": {"completed", "Completed", "verified"}, "harden": {"Verified", "verified", "Applied", "applied", "done", "Done", "success"}}
def resolve(kind, rid):
    """-> dict(label, url, status, ok) for a link; reads through q() so tenant scope applies (out of scope = restricted)."""
    def one(sql): return q(sql, (rid,), one=True)
    try:
        if kind in ("asset", "harden", "decom", "flows", "topology"):
            a = one("SELECT id, name, status, lifecycle_state FROM assets WHERE id=?")
            if not a: return {"label": f"asset #{rid}", "url": "", "status": "restricted", "ok": False}
            base = {"label": a["name"], "url": f"/assets/{rid}"}
            if kind == "asset": return {**base, "status": f"monitoring {a['status'] or 'unknown'}", "ok": a["status"] == "up"}
            if kind == "decom":
                done = (a.get("lifecycle_state") or "") in ("Retired", "Wiped", "Disposed")
                return {**base, "url": "/stockroom", "status": f"Decommissioned ({a['lifecycle_state']})" if done else f"Lifecycle {a.get('lifecycle_state') or 'Active'}", "ok": done}
            if kind == "harden":
                h = q("SELECT status, verify FROM harden_runs WHERE asset_id=? OR target_asset_id=? ORDER BY id DESC LIMIT 1", (rid, rid), one=True)
                okk = bool(h and ((h["status"] or "") in OKS["harden"] or "pass" in (h["verify"] or "").lower()))
                return {**base, "url": f"/assets/{rid}", "status": "Hardening Passed" if okk else (f"Hardening {h['status']}" if h else "Not hardened yet"), "ok": okk}
            if kind == "flows":
                e = q("SELECT ip FROM flow_exporters WHERE asset_id=?", (rid,), one=True)
                if not e: return {**base, "url": "/flows", "status": "no flow exporter", "ok": False}
                r = q("SELECT MAX(in_bps+out_bps) m, AVG(in_bps+out_bps) a FROM flow_ctr WHERE exporter=?", (e["ip"],), one=True) or {}
                return {**base, "url": "/flows", "status": f"peak {((r.get('m') or 0)/1e6):,.1f} Mb/s, avg {((r.get('a') or 0)/1e6):,.1f} Mb/s", "ok": bool(r.get("m"))}
            n = (q("SELECT COUNT(*) n FROM topo_links WHERE a_asset=? OR b_asset=?", (rid, rid), one=True) or {}).get("n", 0)
            return {**base, "url": "/topology", "status": f"{n} topology link(s)", "ok": n > 0}
        if kind == "change":
            r = one("SELECT id, title, status, change_key FROM changes WHERE id=?")
            return {"label": f"{r['change_key'] or 'CHG #%d' % r['id']} {r['title']}", "url": f"/changes/{rid}", "status": f"Change {r['status']}", "ok": r["status"] in OKS["change"]} if r else None
        if kind == "ticket":
            r = one("SELECT id, title, status, ticket_key FROM tickets WHERE id=?")
            return {"label": f"{r['ticket_key'] or '#%d' % r['id']} {r['title']}", "url": f"/tickets/{rid}", "status": r["status"], "ok": r["status"] in OKS["ticket"]} if r else None
        if kind == "fin_request":
            r = one("SELECT id, number, title, status FROM fin_requests WHERE id=?")
            return {"label": f"{r['number']} {r['title']}", "url": f"/finance/requests/{rid}", "status": f"PR {r['status']}", "ok": r["status"] in OKS["fin_request"]} if r else None
        if kind == "fin_order":
            r = one("SELECT id, po_number, status FROM fin_orders WHERE id=?")
            return {"label": r["po_number"], "url": f"/finance/orders/{rid}", "status": "Hardware PO Received" if r["status"] in OKS["fin_order"] else f"PO {r['status']}", "ok": r["status"] in OKS["fin_order"]} if r else None
        if kind == "patch":
            r = one("SELECT id, target_version, status FROM network_patch_plans WHERE id=?")
            return {"label": f"Patch plan #{rid} → {r['target_version'] or ''}", "url": "/netpatch", "status": f"Patch {r['status']}", "ok": r["status"] in OKS["patch"]} if r else None
    except Exception:
        return {"label": f"{kind} #{rid}", "url": "", "status": "unavailable", "ok": False}
    return None

def links_of(pid):
    out = []
    for l in q("SELECT l.*, t.wbs, t.name tname FROM pm_links l LEFT JOIN tasks t ON t.id=l.task_id WHERE l.project_id=? ORDER BY l.kind, l.id", (pid,)):
        r = resolve(l["kind"], l["ref_id"]) or {"label": f"{l['kind']} #{l['ref_id']}", "url": "", "status": "restricted / removed", "ok": False}
        out.append({**l, **r, "kind_label": dict(LINK_KINDS).get(l["kind"], l["kind"])})
    return out

def readiness(links):
    """Headline readiness chips (only kinds that are linked)."""
    chips = []
    for kind, label in (("fin_order", "Hardware PO Received"), ("change", "Change Approved"), ("harden", "Hardening Passed"), ("patch", "Patch Completed"), ("decom", "Old hardware decommissioned")):
        ls = [l for l in links if l["kind"] == kind]
        if ls: chips.append({"label": label, "ok": all(l["ok"] for l in ls), "n": sum(1 for l in ls if l["ok"]), "of": len(ls)})
    return chips

LIVE_CHECKS = {"po_received": "fin_order", "change_approved": "change", "hardening_ok": "harden", "patch_ok": "patch", "decom_clear": "decom", "cmdb_assets_in_scope": "asset", "monitoring_online": "asset"}
def check(key, pid, links=None):
    links = links if links is not None else links_of(pid)
    if key == "acceptance_signed":
        g = q("SELECT 1 FROM pm_gates WHERE project_id=? AND customer_signoff=1 AND status='Passed'", (pid,), one=True); return bool(g), "Customer acceptance signed" if g else "Waiting for customer sign-off"
    kind = LIVE_CHECKS.get(key)
    if not kind: return None, "manual"
    ls = [l for l in links if l["kind"] == kind]
    if key == "cmdb_assets_in_scope": return bool(ls), f"{len(ls)} CMDB asset(s) in scope"
    if not ls: return False, f"nothing linked yet ({dict(LINK_KINDS)[kind]})"
    good = sum(1 for l in ls if l["ok"]); return good == len(ls), f"{good} of {len(ls)} ready"

def gate_view(pid, links=None):
    links = links if links is not None else links_of(pid); out = []
    for g in q("SELECT g.*, t.name, t.wbs, t.finish, t.type FROM pm_gates g JOIN tasks t ON t.id=g.task_id WHERE g.project_id=? ORDER BY t.finish, t.id", (pid,)):
        crit = []
        for c in json.loads(g["criteria"] or "[]"):
            ok, why = check(c.get("live"), pid, links) if c.get("live") else (None, "manual")
            crit.append({**c, "ok": ok, "why": why})
        out.append({**g, "crit": crit, "ready": all(c["ok"] is not False for c in crit)})
    return out

def rag(p, ts, sc, raid):
    if p.get("health_override"): return p["health_override"]
    today = dt.date.today().isoformat()
    late_crit = [t for t in ts if not t["summary"] and sc.get(t["id"], {}).get("critical") and t["finish"] and t["finish"] < today and (t["pct"] or 0) < 100]
    slip = [t for t in ts if t.get("baseline_finish") and t["finish"] and t["finish"] > t["baseline_finish"] and sc.get(t["id"], {}).get("critical")]
    if late_crit or any(r["kind"] == "Issue" and r["status"] not in ("Closed",) and (r["score"] or 0) >= 15 for r in raid): return "Red"
    if slip or any(r["kind"] == "Risk" and r["status"] not in ("Closed",) and (r["score"] or 0) >= 15 for r in raid) or any(t["status"] == "Blocked" for t in ts): return "Amber"
    return "Green"

def summary(pid, p=None):
    p = p or q("SELECT * FROM projects WHERE id=?", (pid,), one=True); ts = tasks_of(pid); sc = sched(pid, ts)
    raid = q("SELECT * FROM pm_raid WHERE project_id=?", (pid,)); leaf = [t for t in ts if not t["summary"]]
    est = sum(t["est_hours"] or 0 for t in leaf)
    pct = round(sum((t["pct"] or 0) * (t["est_hours"] or 0) for t in leaf) / est) if est else round(sum(t["pct"] or 0 for t in leaf) / max(len(leaf), 1)) if leaf else 0
    today = dt.date.today().isoformat()
    nxt = next((t for t in sorted(ts, key=lambda x: x["finish"] or "9") if t["type"] in ("milestone", "gate") and t["status"] != "Done"), None)
    return {"tasks": ts, "sched": sc, "raid": raid, "pct": pct, "rag": rag(p, ts, sc, raid), "late": sum(1 for t in leaf if t["finish"] and t["finish"] < today and (t["pct"] or 0) < 100),
            "blocked": [t for t in leaf if t["status"] == "Blocked" or sc.get(t["id"], {}).get("waiting")], "critical": [t for t in leaf if sc.get(t["id"], {}).get("critical")],
            "next": nxt, "est": est, "actual": sum(t["actual"] or 0 for t in leaf)}

# ---------- project page (tabs) ----------
def project_page(request, pid, u, tab="wbs", msg=""):
    p = guard(u, pid); tab = tab if tab in dict(TABS) else "wbs"
    sm = summary(pid, p); links = links_of(pid); gates = gate_view(pid, links)
    from ..main_p2 import gantt
    from ..db import GROUPS
    can_write = bool(not _nav.is_customer_only(u) and (u.get("is_platform_admin") or (p.get("org_id") is not None and ten.can_write_tenant(u, p["org_id"]))) and _can(u, EDIT))
    raci = {(r["task_id"], r["grp"]): r["val"] for r in q("SELECT * FROM raci WHERE project_id=?", (pid,))}
    te = q("SELECT e.*, t.wbs, t.name tname FROM time_entries e JOIN tasks t ON t.id=e.task_id WHERE t.project_id=? ORDER BY day DESC", (pid,))
    bl = q("SELECT id, n, ts, who, note FROM pm_baselines WHERE project_id=? ORDER BY n DESC", (pid,))
    pcc = None
    if p.get("charge_code_id"):
        got = ten.q_raw("SELECT * FROM charge_codes WHERE id=?", (p["charge_code_id"],)); pcc = got[0] if got else None
    from .custdir import charge_codes_for
    return render(request, "project.html", u, p=p, tab=tab, tabs=TABS, sm=sm, tasks=sm["tasks"], sc=sm["sched"], deps=deps_of(pid), links=links, chips=readiness(links), gates=gates,
                  raid=sorted(sm["raid"], key=lambda r: (r["kind"], -(r["score"] or 0))), baselines=bl, raci=raci, rgroups=[g for g in GROUPS if g not in ("Customer", "HR")], te=te, msg=msg,
                  users=q("SELECT username FROM users ORDER BY lower(username)"), can_write=can_write, statuses=STATUSES, phases=PHASES, raid_kinds=RAID_KINDS, raid_status=RAID_STATUS,
                  link_kinds=LINK_KINDS, audiences=AUDIENCES, gantt_svg=gantt(sm["tasks"]) if tab == "raci" else "", charge_code=pcc,
                  charge_codes=charge_codes_for(p.get("org_id"), active_only=True) if p.get("org_id") else [], events=q("SELECT * FROM pm_events WHERE project_id=? ORDER BY id DESC LIMIT 30", (pid,)))

def _can(u, roles):
    if _nav.is_customer_only(u): return False
    if u.get("is_platform_admin") or u.get("is_admin"): return True
    return bool(set(roles) & set(u.get("group_list") or []))

@router.get("/projects/{pid:int}/gantt.json")
def gantt_json(pid: int, u=Depends(user)):
    guard(u, pid); ts = tasks_of(pid); sc = sched(pid, ts)
    bl = q("SELECT data FROM pm_baselines WHERE project_id=? ORDER BY n DESC LIMIT 1", (pid,), one=True)
    base = json.loads(bl["data"]) if bl else {}
    return {"tasks": [{"id": t["id"], "wbs": t["wbs"], "name": t["name"], "owner": t["owner"], "start": t["start"], "finish": t["finish"], "pct": t["pct"] or 0, "status": t["status"],
                       "type": t["type"] or "task", "summary": t["summary"], "depth": t["depth"], "critical": bool(sc.get(t["id"], {}).get("critical")),
                       "float": sc.get(t["id"], {}).get("float"), "base": base.get(str(t["id"]))} for t in ts],
            "deps": [{"pred": d["pred_id"], "succ": d["succ_id"], "lag": d["lag_days"]} for d in deps_of(pid)], "today": dt.date.today().isoformat()}

@router.post("/projects/{pid:int}/edit")
def project_edit(pid: int, u=Depends(user), name: str = Form(...), owner: str = Form(""), start: str = Form(""), finish: str = Form(""), status: str = Form("Active"),
                 phase: str = Form("Planning"), description: str = Form(""), budget_total: str = Form(""), customer_visible: str = Form(""), sponsor: str = Form(""), health_override: str = Form("")):
    p = guard(u, pid, write=True)
    try: b = float(budget_total.replace(",", "").replace("$", "")) if budget_total.strip() else None
    except ValueError: raise HTTPException(400, "Budget must be a number")
    ex("UPDATE projects SET name=?, owner=?, start=?, finish=?, status=?, phase=?, description=?, budget_total=?, customer_visible=?, sponsor=?, health_override=?, closed_ts=? WHERE id=?",
       (name.strip()[:200] or p["name"], owner, _date(start) or p["start"], _date(finish) or p["finish"], status if status in ("Active", "On hold", "Closed", "Cancelled") else "Active",
        phase if phase in PHASES else "Planning", description[:4000], b, 1 if customer_visible else 0, sponsor[:120], health_override if health_override in ("Green", "Amber", "Red") else None,
        now() if status == "Closed" else None, pid))
    log(u, pid, "project edited", f"status={status} phase={phase}"); return go(f"/projects/{pid}", "Project saved")

# ---------- tasks ----------
@router.post("/tasks/{tid:int}/edit")
def task_edit(request: Request, tid: int, u=Depends(user), name: str = Form(...), owner: str = Form(""), start: str = Form(""), finish: str = Form(""), status: str = Form("To Do"),
              pct: str = Form(""), est_hours: str = Form("0"), type: str = Form("task"), parent_id: str = Form(""), description: str = Form(""), blocked_reason: str = Form(""),
              customer_visible: str = Form(""), back: str = Form("wbs")):
    t = _task(tid); pid = t["project_id"]; guard(u, pid, write=True)
    par = int(parent_id) if parent_id.strip().isdigit() else None
    if par:
        pt = q("SELECT id, project_id, parent_id FROM tasks WHERE id=?", (par,), one=True)
        if not pt or pt["project_id"] != pid or par == tid: raise HTTPException(400, "Parent must be another task in this project")
        anc, seen = pt, set()
        while anc and anc["parent_id"] and anc["id"] not in seen:
            if anc["parent_id"] == tid: raise HTTPException(400, "A task can't be moved under its own subtask")
            seen.add(anc["id"]); anc = q("SELECT id, parent_id FROM tasks WHERE id=?", (anc["parent_id"],), one=True)
    s, f = _date(start) or t["start"], _date(finish) or t["finish"]
    if s and f and f < s: raise HTTPException(400, "Finish must be on or after start")
    if status == "Blocked" and not blocked_reason.strip() and not sched(pid).get(tid, {}).get("waiting"): return go(f"/projects/{pid}?tab={back}", "Blocked needs a reason (or an unfinished predecessor)")
    try: pc = max(0, min(100, int(float(pct)))) if pct.strip() else None
    except ValueError: raise HTTPException(400, "% complete must be a number")
    if status not in STATUSES: raise HTTPException(400, "Unknown status")
    if pc is None: pc = 100 if status == "Done" else (t["pct"] or 0)
    if pc >= 100: status = "Done"
    elif status == "Done": pc = 100
    ex("UPDATE tasks SET name=?, owner=?, start=?, finish=?, status=?, pct=?, est_hours=?, type=?, parent_id=?, description=?, blocked_reason=?, customer_visible=? WHERE id=?",
       (name.strip()[:200], owner, s, f, status, pc, float(est_hours or 0), type if type in TYPES else "task", par, description[:4000], blocked_reason[:300], 1 if customer_visible else 0, tid))
    if type == "gate" and not q("SELECT 1 FROM pm_gates WHERE task_id=?", (tid,), one=True): ex("INSERT INTO pm_gates(task_id, project_id, criteria) VALUES(?,?,'[]')", (tid, pid))
    if par != t["parent_id"]: renumber(pid)
    log(u, pid, "task edited", f"{t['wbs']} status={status}"); return go(f"/projects/{pid}?tab={back}", "Task saved")

@router.post("/tasks/{tid:int}/status")
def task_status(request: Request, tid: int, u=Depends(user), status: str = Form(...)):
    t = _task(tid); pid = t["project_id"]; guard(u, pid, write=True)
    warn = ""
    if status == "Done" and t["type"] == "gate":
        g = q("SELECT status FROM pm_gates WHERE task_id=?", (tid,), one=True)
        if g and g["status"] not in ("Passed", "Waived"): raise HTTPException(409, "Sign the stage gate (Milestones & gates tab) before marking it Done")
    if status in ("In Progress", "Done") and sched(pid).get(tid, {}).get("waiting"): warn = " (heads-up: a predecessor is not Done yet)"
    set_status(tid, status); log(u, pid, "task status", f"{t['wbs']} -> {status}")
    if wants_json(request): return JSONResponse({"ok": True, "status": status, "warn": warn.strip(" ()")})
    return go(f"/projects/{pid}?tab=board", f"{t['name']} moved to {status}{warn}")

@router.post("/tasks/{tid:int}/delete")
def task_delete(tid: int, u=Depends(user)):
    t = _task(tid); pid = t["project_id"]; guard(u, pid, write=True)
    ids, todo = {tid}, [tid]
    while todo:
        k = todo.pop()
        for r in q("SELECT id FROM tasks WHERE parent_id=?", (k,)):
            if r["id"] not in ids: ids.add(r["id"]); todo.append(r["id"])
    ids_json = json.dumps(sorted(ids))
    with conn() as c:
        c.execute("DELETE FROM pm_deps WHERE pred_id IN (SELECT value FROM json_each(?)) OR succ_id IN (SELECT value FROM json_each(?))", (ids_json, ids_json))
        for sql in ("DELETE FROM pm_links WHERE task_id IN (SELECT value FROM json_each(?))", "DELETE FROM raci WHERE task_id IN (SELECT value FROM json_each(?))",
                    "DELETE FROM pm_gates WHERE task_id IN (SELECT value FROM json_each(?))", "DELETE FROM tasks WHERE id IN (SELECT value FROM json_each(?))"):   # time is never deleted (E-07: timesheets are append-only)
            c.execute(sql, (ids_json,))
    renumber(pid); log(u, pid, "task deleted", f"{t['wbs']} {t['name']} (+{len(ids) - 1} subtasks)")
    return go(f"/projects/{pid}", f"Deleted {t['name']}" + (f" and {len(ids) - 1} subtask(s)" if len(ids) > 1 else ""))

@router.post("/projects/{pid:int}/deps")
def dep_add(pid: int, u=Depends(user), pred_id: int = Form(...), succ_id: int = Form(...), lag_days: str = Form("0")):
    guard(u, pid, write=True)
    ts = {t["id"]: t for t in q("SELECT id, wbs, name FROM tasks WHERE project_id=?", (pid,))}
    if pred_id not in ts or succ_id not in ts: raise HTTPException(400, "Both tasks must be in this project")
    edges = [(d["pred_id"], d["succ_id"]) for d in q("SELECT pred_id, succ_id FROM pm_deps WHERE project_id=?", (pid,))]
    cyc = S.would_cycle(edges, pred_id, succ_id)
    if cyc: return go(f"/projects/{pid}?tab=gantt", "Not added: that link would create a loop (" + " → ".join(ts[i]["wbs"] for i in cyc) + ")")
    try: lag = float(lag_days or 0)
    except ValueError: raise HTTPException(400, "Lag must be a number of working days")
    ex("INSERT OR IGNORE INTO pm_deps(project_id, pred_id, succ_id, dep_type, lag_days) VALUES(?,?,?,'FS',?)", (pid, pred_id, succ_id, lag))
    log(u, pid, "dependency added", f"{ts[pred_id]['wbs']} FS {ts[succ_id]['wbs']}"); return go(f"/projects/{pid}?tab=gantt", "Finish-to-start dependency added")

@router.post("/projects/{pid:int}/deps/{did:int}/delete")
def dep_del(pid: int, did: int, u=Depends(user)):
    guard(u, pid, write=True); ex("DELETE FROM pm_deps WHERE id=? AND project_id=?", (did, pid)); log(u, pid, "dependency removed", f"#{did}")
    return go(f"/projects/{pid}?tab=gantt", "Dependency removed")

@router.post("/projects/{pid:int}/reschedule")
def reschedule(pid: int, u=Depends(user)):
    guard(u, pid, write=True); ts = [t for t in tasks_of(pid) if not t["summary"]]
    moves = S.reschedule(ts, [(d["pred_id"], d["succ_id"], d["lag_days"] or 0) for d in deps_of(pid)])
    for tid, (s, f) in moves.items(): ex("UPDATE tasks SET start=?, finish=? WHERE id=?", (s, f, tid))
    log(u, pid, "rescheduled from dependencies", f"{len(moves)} task(s) moved"); return go(f"/projects/{pid}?tab=gantt", f"Rescheduled: {len(moves)} task(s) moved to respect dependencies")

@router.post("/projects/{pid:int}/baseline")
def baseline(pid: int, u=Depends(user), note: str = Form("")):
    guard(u, pid, write=True); ts = tasks_of(pid)
    n = (q("SELECT MAX(n) n FROM pm_baselines WHERE project_id=?", (pid,), one=True) or {}).get("n") or 0
    data = {str(t["id"]): {"start": t["start"], "finish": t["finish"], "est": t["est_hours"]} for t in ts}
    ex("INSERT INTO pm_baselines(project_id, n, ts, who, note, data) VALUES(?,?,?,?,?,?)", (pid, n + 1, now(), u["username"], note[:200], json.dumps(data)))
    for t in ts: ex("UPDATE tasks SET baseline_start=?, baseline_finish=? WHERE id=?", (t["start"], t["finish"], t["id"]))
    log(u, pid, "baseline set", f"#{n + 1}"); return go(f"/projects/{pid}?tab=gates", f"Baseline {n + 1} saved ({len(ts)} tasks)")

def variance(t):
    if not (t.get("baseline_finish") and t.get("finish")): return None
    return S.workdays_between(t["baseline_finish"], t["finish"])

# ---------- RAID ----------
@router.post("/projects/{pid:int}/raid")
def raid_add(pid: int, u=Depends(user), kind: str = Form(...), title: str = Form(...), owner: str = Form(""), probability: int = Form(3), impact: int = Form(3), mitigation: str = Form(""), due: str = Form("")):
    guard(u, pid, write=True)
    if kind not in RAID_KINDS: raise HTTPException(400, "Unknown RAID type")
    p, i = max(1, min(5, probability)), max(1, min(5, impact))
    ex("INSERT INTO pm_raid(project_id, kind, title, owner, probability, impact, score, mitigation, due, created, updated, who) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
       (pid, kind, title.strip()[:200], owner, p, i, p * i, mitigation[:2000], _date(due), now(), now(), u["username"]))
    log(u, pid, "RAID added", f"{kind}: {title[:80]}"); return go(f"/projects/{pid}?tab=raid", f"{kind} logged")

@router.post("/projects/{pid:int}/raid/{rid:int}")
def raid_edit(pid: int, rid: int, u=Depends(user), status: str = Form(...), mitigation: str = Form(""), probability: int = Form(3), impact: int = Form(3)):
    guard(u, pid, write=True)
    if status not in RAID_STATUS: raise HTTPException(400, "Unknown status")
    p, i = max(1, min(5, probability)), max(1, min(5, impact))
    ex("UPDATE pm_raid SET status=?, mitigation=?, probability=?, impact=?, score=?, updated=? WHERE id=? AND project_id=?", (status, mitigation[:2000], p, i, p * i, now(), rid, pid))
    log(u, pid, "RAID updated", f"#{rid} {status}"); return go(f"/projects/{pid}?tab=raid", "RAID item saved")

# ---------- gates ----------
@router.post("/projects/{pid:int}/gates/new")
def gate_new(pid: int, u=Depends(user), name: str = Form(...), finish: str = Form(...), criteria: str = Form(""), customer_signoff: str = Form(""), kind: str = Form("gate")):
    guard(u, pid, write=True); d = _date(finish)
    crit = [{"text": x.strip()} for x in criteria.splitlines() if x.strip()]
    tid = ex("INSERT INTO tasks(project_id, wbs, name, start, finish, pct, est_hours, type, status, customer_visible, sort) VALUES(?,?,?,?,?,0,0,?,'To Do',?,999)",
             (pid, "99", name.strip()[:200], d, d, "milestone" if kind == "milestone" else "gate", 1 if customer_signoff else 0))
    if kind != "milestone": ex("INSERT INTO pm_gates(task_id, project_id, kind, criteria, customer_signoff) VALUES(?,?,?,?,?)", (tid, pid, "acceptance" if customer_signoff else "stage", json.dumps(crit), 1 if customer_signoff else 0))
    renumber(pid); log(u, pid, "gate added" if kind != "milestone" else "milestone added", name[:80]); return go(f"/projects/{pid}?tab=gates", "Added")

def decide_gate(u, pid, tid, decision, password, comment, customer=False):
    g = q("SELECT * FROM pm_gates WHERE task_id=? AND project_id=?", (tid, pid), one=True)
    if not g: raise HTTPException(404, "Gate not found")
    if decision not in GATE_STATUS: raise HTTPException(400, "Unknown decision")
    if decision == "Waived" and not comment.strip(): return "A waiver needs a comment"
    if decision == "Passed" and not customer and not next((x for x in gate_view(pid) if x["task_id"] == tid), {}).get("ready", True): return "Live criteria are not met yet (waive with a comment, or fix the linked items)"
    from . import approvals
    rec, err = approvals.sign(u, password, "pmaccept" if customer else "pmgate", tid, decision, comment, force=True)
    if err: return err
    ex("UPDATE pm_gates SET status=?, signed_by=?, esign_id=?, ts=?, comment=? WHERE task_id=?", (decision, u["username"], rec["id"], now(), comment[:500], tid))
    if decision in ("Passed", "Waived"): set_status(tid, "Done")
    log(u, pid, "customer acceptance" if customer else "gate decided", f"task {tid}: {decision} (e-sign #{rec['id']})"); return None

@router.post("/projects/{pid:int}/gates/{tid:int}/decide")
def gate_decide(pid: int, tid: int, u=Depends(user), decision: str = Form(...), password: str = Form(""), comment: str = Form("")):
    guard(u, pid, write=True); require(u, "PM", "ISSO")
    err = decide_gate(u, pid, tid, decision, password, comment); return go(f"/projects/{pid}?tab=gates", err or f"Gate {decision} (e-signed)")

def snapshot(kind, ref):
    t = dict(q("SELECT id, project_id, name, wbs, finish, status FROM tasks WHERE id=?", (ref,), one=True) or {})
    t["gate"] = dict(q("SELECT kind, criteria, status FROM pm_gates WHERE task_id=?", (ref,), one=True) or {}); return t

# ---------- links ----------
@router.post("/projects/{pid:int}/links")
def link_add(pid: int, u=Depends(user), kind: str = Form(...), ref: str = Form(...), task_id: str = Form(""), note: str = Form("")):
    guard(u, pid, write=True)
    if kind not in dict(LINK_KINDS): raise HTTPException(400, "Unknown link type")
    rid = _lookup(kind, ref.strip())
    if not rid: return go(f"/projects/{pid}?tab=links", f"Not found (or not visible to you): {ref}")
    tid = int(task_id) if task_id.isdigit() and q("SELECT 1 FROM tasks WHERE id=? AND project_id=?", (int(task_id), pid), one=True) else None
    ex("INSERT OR IGNORE INTO pm_links(project_id, task_id, kind, ref_id, note, who, ts) VALUES(?,?,?,?,?,?,?)", (pid, tid, kind, rid, note[:200], u["username"], now()))
    log(u, pid, "linked", f"{kind} #{rid}"); return go(f"/projects/{pid}?tab=links", "Linked")

def _lookup(kind, ref):
    """Accept an id, a key (CHG-0001 / INC-0001 / PR-0001 / PO-0001) or an asset name; always through q() (tenant scope)."""
    k = ref.upper()
    if kind in ("asset", "harden", "decom", "flows", "topology"):
        r = q("SELECT id FROM assets WHERE id=? OR lower(name)=lower(?) OR serial=?", (int(ref) if ref.isdigit() else -1, ref, ref), one=True)
    elif kind == "change": r = q("SELECT id FROM changes WHERE id=? OR change_key=?", (int(ref) if ref.isdigit() else -1, k), one=True)
    elif kind == "ticket": r = q("SELECT id FROM tickets WHERE id=? OR ticket_key=?", (int(ref) if ref.isdigit() else -1, k), one=True)
    elif kind == "fin_request": r = q("SELECT id FROM fin_requests WHERE id=? OR number=?", (int(ref) if ref.isdigit() else -1, k), one=True)
    elif kind == "fin_order": r = q("SELECT id FROM fin_orders WHERE id=? OR po_number=?", (int(ref) if ref.isdigit() else -1, k), one=True)
    else: r = q("SELECT id FROM network_patch_plans WHERE id=?", (int(ref) if ref.isdigit() else -1,), one=True)
    return r["id"] if r else None

@router.post("/projects/{pid:int}/links/{lid:int}/delete")
def link_del(pid: int, lid: int, u=Depends(user)):
    guard(u, pid, write=True); ex("DELETE FROM pm_links WHERE id=? AND project_id=?", (lid, pid)); log(u, pid, "unlinked", f"#{lid}")
    return go(f"/projects/{pid}?tab=links", "Link removed")

@router.post("/tasks/{tid:int}/pr")
def task_pr(tid: int, u=Depends(user)):
    """1-click draft purchase request from a task (lines from linked assets), linked back to the task."""
    t = _task(tid); p = guard(u, t["project_id"], write=True)
    from . import finproc as F
    F._staff(u, F.PROC_CREATE)
    assets = [l for l in links_of(p["id"]) if l["task_id"] == tid and l["kind"] in ("asset", "decom")]
    lines = [{"description": f"Replacement for {a['label']}", "qty": 1, "unit_cost": 0, "line_kind": "Hardware"} for a in assets] or [{"description": t["name"], "qty": 1, "unit_cost": 0, "line_kind": "Hardware"}]
    rid = F._create_pr(u, f"{p['name']}: {t['name']}"[:200], f"From project task {t['wbs']}", "Hardware", "Hardware refresh", p.get("org_id"), source="project", source_ref=str(p["id"]), lines=lines, project_id=p["id"])
    ex("INSERT OR IGNORE INTO pm_links(project_id, task_id, kind, ref_id, who, ts) VALUES(?,?,?,?,?,?)", (p["id"], tid, "fin_request", rid, u["username"], now()))
    log(u, p["id"], "draft PR created from task", f"{t['wbs']} -> request #{rid}"); return go(f"/finance/requests/{rid}", "Draft purchase request created from the project task")

# ---------- templates ----------
@router.get("/projects/templates", response_class=HTMLResponse)
def templates_page(request: Request, msg: str = "", u=Depends(user)):
    _staff(u)
    from . import pm_templates as PT
    return render(request, "project_templates.html", u, tpls=PT.catalog(), orgs=ten.writable_orgs(u), msg=msg, today=dt.date.today().isoformat(), can_create=_can(u, EDIT))

@router.post("/projects/from-template")
def from_template(request: Request, u=Depends(user), template: str = Form(...), name: str = Form(...), start: str = Form(...), org_id: str = Form(""), owner: str = Form(""), confirm: str = Form("")):
    _staff(u); require(u, *EDIT)
    from . import pm_templates as PT
    if template not in PT.TEMPLATES: raise HTTPException(400, "Unknown template")
    oid = ten.target_org(u, org_id); s = _date(start)
    plan = PT.plan(template, s)
    if not confirm:
        return render(request, "project_templates.html", u, tpls=PT.catalog(), orgs=ten.writable_orgs(u), preview={"template": template, "name": name, "start": s, "org_id": oid or "", "owner": owner, "plan": plan},
                      today=s, can_create=True, msg="")
    with conn() as c: pid = PT.instantiate(c, template, name.strip()[:200], s, oid, owner or u["username"], u["username"])
    log(u, pid, "created from template", template); return go(f"/projects/{pid}", f"Created from the {template} template: {len(plan['tasks'])} tasks")

# ---------- reports ----------
def report_data(pid, aud):
    p = q("SELECT * FROM projects WHERE id=?", (pid,), one=True); sm = summary(pid, p); links = links_of(pid)
    d = {"p": p, "sm": sm, "aud": aud, "gates": gate_view(pid, links), "links": links, "chips": readiness(links)}
    if aud == "finance":
        prs = q("SELECT id, number, title, status, total_est, total_sel FROM fin_requests WHERE project_id=? ORDER BY id", (pid,))
        pos = q("SELECT id, po_number, status, total FROM fin_orders WHERE project_id=? OR request_id IN (SELECT id FROM fin_requests WHERE project_id=?) ORDER BY id", (pid, pid))
        d.update(prs=prs, pos=pos, committed=sum(o["total"] or 0 for o in pos), requested=sum((r["total_sel"] or r["total_est"] or 0) for r in prs))
    return d

REPORT_COLS = {"pm": ["WBS", "Task", "Owner", "Status", "Start", "Finish", "% done", "Critical", "Slip (days)"], "engineering": ["WBS", "Task", "Owner", "Status", "Finish", "Blocked reason"],
               "finance": ["WBS", "Task", "Est hours", "Actual hours"], "customer": ["Milestone", "Date", "Status"]}
def report_rows(d):
    ts, sc, aud = d["sm"]["tasks"], d["sm"]["sched"], d["aud"]
    if aud == "customer": return [[t["name"], t["finish"], t["status"]] for t in ts if t["type"] in ("milestone", "gate") or t.get("customer_visible")]
    if aud == "finance": return [[t["wbs"], t["name"], t["est_hours"] or 0, t["actual"] or 0] for t in ts if not t["summary"]]
    if aud == "engineering": return [[t["wbs"], t["name"], t["owner"] or "", t["status"], t["finish"], t.get("blocked_reason") or ""] for t in ts if not t["summary"] and t["status"] != "Done"]
    return [[t["wbs"], t["name"], t["owner"] or "", t["status"], t["start"], t["finish"], t["pct"], "yes" if sc.get(t["id"], {}).get("critical") else "", variance(t) or ""] for t in ts]

@router.get("/projects/{pid:int}/report/{aud}")
def report(request: Request, pid: int, aud: str, fmt: str = "html", u=Depends(user)):
    guard(u, pid)
    if aud not in dict(AUDIENCES): raise HTTPException(404, "Unknown report")
    if aud == "finance" and not _can(u, ("Finance", "PM", "Auditor")): raise HTTPException(403, "Finance report: Finance, PM or Auditor")
    d = report_data(pid, aud)
    if fmt in ("csv", "xlsx", "pdf"):
        from ..exports import export
        return export(f"project_{aud}_report", fmt, data=(REPORT_COLS[aud], report_rows(d)), title=f"{d['p']['name']} - {dict(AUDIENCES)[aud]} status report")
    return render(request, "project_report.html", u, rows=report_rows(d), cols=REPORT_COLS[aud], audiences=AUDIENCES, **d)

# ---------- customer portal: status + e-signed acceptance ----------
def _cust_project(u, pid):
    p = q("SELECT * FROM projects WHERE id=? AND customer_visible=1", (pid,), one=True)   # SCOPE_HOOK: only the customer's own orgs
    if not p or p.get("org_id") is None: raise HTTPException(404, "Project not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, p["org_id"], write=False)
    return p
def portal_projects(u):
    try: return q("SELECT id, name, status, finish FROM projects WHERE customer_visible=1 AND org_id IS NOT NULL ORDER BY name")
    except Exception: return []

@router.get("/portal/projects", response_class=HTMLResponse)
def portal_list(request: Request, u=Depends(user)):
    return render(request, "portal_project.html", u, plist=[{**p, "sm": summary(p["id"])} for p in portal_projects(u)], p=None)

@router.get("/portal/projects/{pid:int}", response_class=HTMLResponse)
def portal_project(request: Request, pid: int, msg: str = "", u=Depends(user)):
    p = _cust_project(u, pid); sm = summary(pid, p)
    gates = [g for g in gate_view(pid) if g["customer_signoff"]]
    ms = [t for t in sm["tasks"] if t["type"] in ("milestone", "gate") or t.get("customer_visible")]
    return render(request, "portal_project.html", u, p=p, sm=sm, ms=ms, gates=gates, msg=msg, plist=None)

@router.post("/portal/projects/{pid:int}/accept/{tid:int}")
def portal_accept(pid: int, tid: int, u=Depends(user), decision: str = Form(...), password: str = Form(""), comment: str = Form("")):
    p = _cust_project(u, pid)
    if not (u.get("is_platform_admin") or ten.can_write_tenant(u, p["org_id"])): raise HTTPException(403, "Read-only accounts can't sign acceptance")
    if not q("SELECT 1 FROM pm_gates WHERE task_id=? AND project_id=? AND customer_signoff=1", (tid, pid), one=True): raise HTTPException(404, "Not an acceptance sign-off")
    err = decide_gate(u, pid, tid, {"Accept": "Passed", "Reject": "Failed"}.get(decision, ""), password, comment, customer=True)
    return go(f"/portal/projects/{pid}", err or ("Accepted. Thank you, your e-signature is recorded." if decision == "Accept" else "Rejection recorded; the project team will follow up."))

def portfolio_extra(ps):
    for p in ps:
        try:
            sm = summary(p["id"], p); p["rag"] = sm["rag"]; p["next"] = sm["next"]; p["kind"] = p.get("kind") or "project"
        except Exception: p["rag"] = ""; p["next"] = None
    return ps

JINJA = {"pm_portal_projects": portal_projects, "pm_variance": variance}


# ── Pillar 161: Program Delivery Gates, RAID & Baseline Governance ──────────
def audit_program_delivery_raid() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        raid = _q("SELECT id, kind, title, owner, status, probability, impact, score, mitigation, due FROM pm_raid")
    except Exception:
        raid = []
    try:
        gates = _q("SELECT task_id, project_id, kind, status, signed_by, esign_id FROM pm_gates")
    except Exception:
        gates = []

    closed = {"closed", "resolved", "mitigated", "done", "completed"}
    open_raid = [r for r in raid if str(r.get("status") or "Open").strip().lower() not in closed]
    crit_unmitigated = [
        r for r in open_raid
        if (int(r.get("score") or (int(r.get("probability") or 3) * int(r.get("impact") or 3))) >= 15)
        and not str(r.get("mitigation") or "").strip()
    ]
    overdue_raid = [r for r in open_raid if str(r.get("due") or "").strip() and str(r.get("due"))[:10] < today]
    unowned_raid = [r for r in open_raid if not str(r.get("owner") or "").strip()]
    unsigned_approved_gates = [
        g for g in gates
        if str(g.get("status") or "").strip().lower() in ("approved", "passed", "closed", "complete")
        and (not str(g.get("signed_by") or "").strip() or not g.get("esign_id"))
    ]

    if crit_unmitigated:
        findings.append({
            "id": "PM-001", "severity": "critical",
            "title": f"{len(crit_unmitigated)} high-severity RAID risks/issues (score >= 15) lack a mitigation plan",
            "detail": f"Items: {', '.join(str(r.get('title') or r.get('id')) for r in crit_unmitigated[:5])}",
            "recommendation": "Document concrete mitigation plans and contingency owners for all critical RAID entries.",
        })
    if overdue_raid:
        findings.append({
            "id": "PM-002", "severity": "high",
            "title": f"{len(overdue_raid)} open RAID items are past their target due date",
            "detail": f"Overdue: {', '.join(str(r.get('title') or r.get('id')) for r in overdue_raid[:5])}",
            "recommendation": "Escalate overdue RAID actions during weekly program governance reviews.",
        })
    if unsigned_approved_gates:
        findings.append({
            "id": "PM-003", "severity": "high",
            "title": f"{len(unsigned_approved_gates)} approved/closed stage gates lack cryptographic e-signature attribution",
            "detail": f"Gate task IDs: {', '.join(str(g.get('task_id')) for g in unsigned_approved_gates[:5])}",
            "recommendation": "Require signed_by and esign_id on every stage-gate approval for audit defensibility.",
        })
    if unowned_raid:
        findings.append({
            "id": "PM-004", "severity": "medium",
            "title": f"{len(unowned_raid)} open RAID items have no assigned owner",
            "detail": f"Items: {', '.join(str(r.get('title') or r.get('id')) for r in unowned_raid[:5])}",
            "recommendation": "Assign a named owner to every active risk, assumption, issue, and dependency.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "program_delivery_raid",
        "title": "Program Delivery Gates, RAID & Baseline Governance",
        "framework": "PMI PMBOK / ISO 21502 / GovCon Program Control",
        "score": score, "grade": grade,
        "summary": {
            "open_raid_items": len(open_raid),
            "critical_unmitigated_raid": len(crit_unmitigated),
            "overdue_raid_items": len(overdue_raid),
            "unowned_raid_items": len(unowned_raid),
            "gates_total": len(gates),
            "unsigned_approved_gates": len(unsigned_approved_gates),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_program_delivery_raid_md(res: dict) -> str:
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
        lines.append("- None. Program RAID and stage-gate governance is clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/program-delivery-raid-audit")
def api_program_delivery_raid_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_program_delivery_raid()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_program_delivery_raid_md(res), media_type="text/markdown")
    return JSONResponse(res)
