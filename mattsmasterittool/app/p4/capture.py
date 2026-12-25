"""B-25 guided evidence capture: an ISSO asks a named person for the evidence a manual control needs; the person ticks the required items, uploads
the files and submits; the upload lands in the shared evidence store (collector='upload', custody chain) as a result an ISSO signs off on the shared
e-signed route (the person who supplied it cannot sign it). Sign-offs expire like any other; a renewal task is opened before that day.
Internal sources (evidence.register_internal_source) can be snapshotted into a task as derivation='internal_snapshot' artifacts."""
from __future__ import annotations
import datetime as dt, json, os
from fastapi import APIRouter, Request, Depends, HTTPException, UploadFile, Form
from fastapi.responses import RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from . import evidence as ev, tenancy as ten

router = APIRouter()
ADMIN = ("Admin", "ISSO")
SCHEMA = """
CREATE TABLE IF NOT EXISTS capture_plans(id INTEGER PRIMARY KEY, framework_key TEXT NOT NULL, ctrl_id TEXT NOT NULL, title TEXT NOT NULL, instructions TEXT, required TEXT DEFAULT '[]',
  who_role TEXT, renew_days INTEGER DEFAULT 14, source TEXT DEFAULT 'custom', UNIQUE(framework_key, ctrl_id));
CREATE TABLE IF NOT EXISTS capture_tasks(id INTEGER PRIMARY KEY, asset_id INTEGER, system_id INTEGER, framework_key TEXT, ctrl_id TEXT, plan_id INTEGER, assignee TEXT, due TEXT,
  state TEXT DEFAULT 'open', artifact_ids TEXT DEFAULT '[]', created_by TEXT, created_ts TEXT, completed_ts TEXT, renew_of INTEGER,
  title TEXT, instructions TEXT, required TEXT DEFAULT '[]', result_id INTEGER, renew_days INTEGER DEFAULT 14, note TEXT);
CREATE INDEX IF NOT EXISTS ix_capture_assignee ON capture_tasks(assignee, state);
"""
SEEDS = [  # (framework_key, ctrl_id, title, instructions, required, who_role, renew_days); generic starting points an admin can edit
    ("general", "backup-restore-test", "Backup restore test", "Restore a recent backup to a test location and attach the log or a screenshot that shows it worked.",
     ["Restore log or screenshot", "Date and system restored"], "Server", 14),
    ("general", "physical-access-review", "Physical access review", "Attach the current access list for the room or cage and the reviewer's sign-off.",
     ["Current access list", "Reviewer name and date"], "ISSO", 14),
    ("general", "security-awareness-training", "Security awareness training records", "Attach the training completion report for the period.",
     ["Completion report", "Roster used for the report"], "ISSO", 14)]
STATES = ("open", "submitted", "attested", "expired", "cancelled")

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        for s in SEEDS:
            c.execute("INSERT OR IGNORE INTO capture_plans(framework_key,ctrl_id,title,instructions,required,who_role,renew_days,source) VALUES(?,?,?,?,?,?,?,'builtin')", (s[0], s[1], s[2], s[3], json.dumps(s[4]), s[5], s[6]))
    ten._tables.clear()

def _day(): return dt.date.today()
def _audit(who, text): ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, text))
def _req(task): return json.loads(task.get("required") or "[]")

def _may_see(u, t):
    return t["assignee"] == u["username"] or bool(set(u.get("group_list") or []) & set(ADMIN)) or bool(u.get("is_platform_admin"))

def _task(u, tid):
    t = q("SELECT * FROM capture_tasks WHERE id=?", (tid,), one=True)   # the tenant scope hook hides other customers' tasks
    if not t or not q("SELECT 1 FROM assets WHERE id=?", (t["asset_id"],), one=True) or not _may_see(u, t): raise HTTPException(404)
    return t

def _asset_write(u, aid):
    from .stigview import _asset
    return _asset(u, aid, True)

def _assignee_ok(username, org_id):
    if not q("SELECT 1 FROM users WHERE username=?", (username,), one=True): return False
    u = q("SELECT platform_admin FROM users WHERE username=?", (username,), one=True)
    if u and u.get("platform_admin"): return True
    sc = ten.scope_for_user(username)
    return isinstance(sc, dict) and org_id in (sc.get("allowed") or set())

def create_task(u, asset_id, ctrl_id, assignee, due, plan_id=None, title="", instructions="", renew_of=None, system_id=None):
    """Create an open task. Raises ValueError for bad input, HTTPException for tenancy. Returns the task id."""
    a = _asset_write(u, asset_id); ctrl_id = (ctrl_id or "").strip()[:80]
    if not ctrl_id: raise ValueError("a control is required")
    try: d = dt.date.fromisoformat(due or "")
    except ValueError: raise ValueError("a due date (YYYY-MM-DD) is required")
    if d < _day() or d > _day() + dt.timedelta(days=730): raise ValueError("the due date must be within the next two years")
    if not _assignee_ok((assignee or "").strip(), a["org_id"]): raise ValueError("the assignee must be an existing user with access to this customer")
    plan = q("SELECT * FROM capture_plans WHERE id=?", (plan_id,), one=True) if plan_id else None
    if plan_id and not plan: raise ValueError("unknown plan")
    ttl = (title or "").strip()[:200] or (plan or {}).get("title") or ctrl_id
    tid = ex("INSERT INTO capture_tasks(asset_id,system_id,framework_key,ctrl_id,plan_id,assignee,due,state,created_by,created_ts,renew_of,title,instructions,required,renew_days) VALUES(?,?,?,?,?,?,?,'open',?,?,?,?,?,?,?)",
             (asset_id, system_id, (plan or {}).get("framework_key") or "general", ctrl_id, plan_id, assignee.strip(), d.isoformat(), u["username"], now(), renew_of, ttl,
              (instructions or "").strip()[:2000] or (plan or {}).get("instructions") or "", (plan or {}).get("required") or "[]", (plan or {}).get("renew_days") or 14))
    _audit(u["username"], f"capture: task created id={tid} ctrl={ctrl_id} assignee={assignee.strip()}"); return tid

async def submit(u, t, ticked, files, note=""):
    """The assignee submits: required items ticked, at least one file. Creates the result an ISSO signs. Raises ValueError."""
    if t["state"] != "open": raise ValueError("this task is not open")
    if t["assignee"] != u["username"]: raise HTTPException(403, "only the assignee can submit evidence")
    missing = [x for x in _req(t) if x not in set(ticked)]
    if missing: raise ValueError("tick every required item: " + ", ".join(missing))
    files = [f for f in (files or []) if getattr(f, "filename", "")]
    if not files: raise ValueError("attach at least one file")
    from ..security import read_upload_limited
    blobs = [(f.filename, await read_upload_limited(f, max_bytes=32 * 1024 * 1024)) for f in files]
    rid = ex("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,reason,ctrl_ids,title,severity,ts,domain) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (t["asset_id"], 0, t["ctrl_id"], "CAPTURE", "manual", "review", f"Evidence supplied by {u['username']} for capture task #{t['id']}" + (f": {note.strip()[:300]}" if note.strip() else ""),
              json.dumps([t["ctrl_id"]]), t["title"], "Medium", now(), "linux"))
    ids = []
    try:
        for fn, data in blobs: ids.append(ev.store_upload(rid, t["asset_id"], fn, data, u["username"]))
        ex("UPDATE capture_tasks SET state='submitted', result_id=?, artifact_ids=?, note=? WHERE id=? AND state='open'", (rid, json.dumps(ids), note.strip()[:500], t["id"]))
    except BaseException:
        for i in ids: ev.discard(i, u["username"], "capture submit failed")
        ex("DELETE FROM linux_evid_results WHERE id=?", (rid,)); raise
    _audit(u["username"], f"capture: submitted id={t['id']} artifacts={len(ids)}"); return rid

def sync(today=None):
    """Move tasks along from the sign-off state of their result; open a renewal task before expiry; mark expired ones; remind about due tasks. Daily-safe."""
    from .. import alerts
    today = today or _day(); n = 0
    for t in q("SELECT * FROM capture_tasks WHERE state IN ('submitted','attested')"):
        r = q("SELECT signoff_by, signoff_verdict, signoff_state, signoff_expires FROM linux_evid_results WHERE id=?", (t["result_id"],), one=True)
        if not r: continue
        if t["state"] == "submitted" and r["signoff_state"] == "signed":
            if r["signoff_verdict"] == "fail":   # the reviewer rejected it: back to the assignee
                ex("UPDATE capture_tasks SET state='open', result_id=NULL, artifact_ids='[]' WHERE id=?", (t["id"],)); _audit("system", f"capture: returned id={t['id']} (reviewer rejected the evidence)")
            else: ex("UPDATE capture_tasks SET state='attested', completed_ts=? WHERE id=?", (now(), t["id"])); _audit("system", f"capture: attested id={t['id']}")
            n += 1
        elif t["state"] == "attested" and r["signoff_expires"]:
            exp = dt.date.fromisoformat(r["signoff_expires"])
            if exp < today or r["signoff_state"] == "expired":
                ex("UPDATE capture_tasks SET state='expired' WHERE id=?", (t["id"],)); _audit("system", f"capture: expired id={t['id']}"); n += 1
            if (exp - today).days <= (t["renew_days"] or 14) and not q("SELECT 1 FROM capture_tasks WHERE renew_of=?", (t["id"],), one=True):
                aid = ex("INSERT INTO capture_tasks(asset_id,system_id,framework_key,ctrl_id,plan_id,assignee,due,state,created_by,created_ts,renew_of,title,instructions,required,renew_days) VALUES(?,?,?,?,?,?,?,'open','system',?,?,?,?,?,?)",
                         (t["asset_id"], t["system_id"], t["framework_key"], t["ctrl_id"], t["plan_id"], t["assignee"], max(exp, today).isoformat(), now(), t["id"], t["title"], t["instructions"], t["required"], t["renew_days"]))
                _audit("system", f"capture: task created id={aid} ctrl={t['ctrl_id']} assignee={t['assignee']}"); n += 1
    for t in q("SELECT t.*, a.org_id FROM capture_tasks t JOIN assets a ON a.id=t.asset_id WHERE t.state='open' AND t.due<=?", ((today + dt.timedelta(days=3)).isoformat(),)):
        late = t["due"] < today.isoformat()
        alerts.fire("CAPTURE_DUE", "warning" if late else "info", f"Evidence {'overdue' if late else 'due soon'}: {t['title']} ({t['ctrl_id']}) assigned to {t['assignee']}, due {t['due']}.", org_id=t["org_id"], asset_id=t["asset_id"])
    return n

def tick(): sync()

def _cards(u):
    rows = q("SELECT t.*, a.name AS asset FROM capture_tasks t JOIN assets a ON a.id=t.asset_id ORDER BY t.due, t.id")
    rows = [r for r in rows if _may_see(u, r)]
    for r in rows: r["req"] = _req(r)
    return rows

@router.get("/capture")
def home(request: Request, msg: str = "", u=Depends(user)):
    sync(); rows = _cards(u); mine = [r for r in rows if r["assignee"] == u["username"]]
    admin = bool(u.get("is_platform_admin") or set(u.get("group_list") or []) & set(ADMIN))
    assets = sorted(q("SELECT id, name FROM assets ORDER BY name COLLATE NOCASE"), key=lambda a: a["name"].lower()) if admin else []
    users_ = sorted(r["username"] for r in q("SELECT username FROM users")) if admin else []
    plans = q("SELECT id, framework_key, ctrl_id, title FROM capture_plans ORDER BY title COLLATE NOCASE")
    return render(request, "capture.html", u, rows=rows if admin else mine, mine=mine, admin=admin, assets=assets, users=users_, plans=plans, msg=msg)

@router.get("/capture/plans")
def plans_page(request: Request, msg: str = "", u=Depends(user)):
    plans = q("SELECT * FROM capture_plans ORDER BY title COLLATE NOCASE")
    for p in plans: p["req"] = json.loads(p["required"] or "[]")
    return render(request, "capture_plans.html", u, plans=plans, can_edit=bool(u.get("is_platform_admin")), msg=msg)

@router.post("/capture/plans")
async def plans_save(request: Request, u=Depends(user)):
    ten.require_platform(u); f = await request.form()
    fk, cid, ttl = (f.get("framework_key") or "").strip()[:60], (f.get("ctrl_id") or "").strip()[:80], (f.get("title") or "").strip()[:200]
    if not (fk and cid and ttl): return RedirectResponse("/capture/plans?msg=framework, control and title are required", 303)
    req = json.dumps([x.strip()[:200] for x in (f.get("required") or "").splitlines() if x.strip()][:20])
    days = int(f.get("renew_days")) if str(f.get("renew_days") or "").isdigit() and 1 <= int(f.get("renew_days")) <= 365 else 14
    ex("INSERT INTO capture_plans(framework_key,ctrl_id,title,instructions,required,who_role,renew_days,source) VALUES(?,?,?,?,?,?,?,'custom') ON CONFLICT(framework_key,ctrl_id) DO UPDATE SET title=excluded.title, instructions=excluded.instructions, required=excluded.required, who_role=excluded.who_role, renew_days=excluded.renew_days",
       (fk, cid, ttl, (f.get("instructions") or "").strip()[:2000], req, (f.get("who_role") or "").strip()[:40], days))
    audit(u, f"capture: plan saved {fk}/{cid}"); return RedirectResponse("/capture/plans?msg=Saved", 303)

@router.post("/capture/new")
async def new(request: Request, u=Depends(user)):
    require(u, *ADMIN); f = await request.form()
    try:
        aid = int(f.get("asset_id") or 0); pid = int(f.get("plan_id")) if str(f.get("plan_id") or "").isdigit() else None
        plan = q("SELECT * FROM capture_plans WHERE id=?", (pid,), one=True) if pid else None
        tid = create_task(u, aid, (f.get("ctrl_id") or (plan or {}).get("ctrl_id") or ""), (f.get("assignee") or ""), (f.get("due") or ""), pid, (f.get("title") or ""), (f.get("instructions") or ""))
    except ValueError as e: return RedirectResponse(f"/capture?msg={e}", 303)
    return RedirectResponse(f"/capture/{tid}", 303)

@router.get("/capture/{tid:int}")
def detail(request: Request, tid: int, msg: str = "", u=Depends(user)):
    sync(); t = _task(u, tid); t["req"] = _req(t)
    items = [i for i in q("SELECT id, op, size, sha256, collector, derivation FROM linux_evid_items WHERE result_id=? ORDER BY id", (t["result_id"],))] if t["result_id"] else []
    admin = bool(u.get("is_platform_admin") or set(u.get("group_list") or []) & set(ADMIN))
    return render(request, "capture_task.html", u, t=t, items=items, admin=admin, mine=t["assignee"] == u["username"], sources=sorted(ev.INTERNAL), msg=msg,
                  asset=(q("SELECT name FROM assets WHERE id=?", (t["asset_id"],), one=True) or {}).get("name"))

@router.post("/capture/{tid:int}")
async def act(request: Request, tid: int, u=Depends(user)):
    t = _task(u, tid); f = await request.form(); action = f.get("action")
    if action == "cancel":
        require(u, *ADMIN); _asset_write(u, t["asset_id"])
        if t["state"] != "open": return RedirectResponse(f"/capture/{tid}?msg=Only open tasks can be cancelled", 303)
        ex("UPDATE capture_tasks SET state='cancelled' WHERE id=?", (tid,)); audit(u, f"capture: cancelled id={tid}"); return RedirectResponse(f"/capture/{tid}?msg=Cancelled", 303)
    if action != "submit": raise HTTPException(400, "unknown action")
    if t["assignee"] != u["username"]: raise HTTPException(403, "only the assignee can submit evidence")
    try:
        rid = await submit(u, t, f.getlist("ticked"), [x for x in f.getlist("files") if isinstance(x, UploadFile) or hasattr(x, "filename")], f.get("note") or "")
        src = (f.get("source") or "").strip()
        if src:
            org = (q("SELECT org_id FROM assets WHERE id=?", (t["asset_id"],), one=True) or {}).get("org_id")
            new_ids = ev.use_internal(src, org, t["asset_id"], rid, u["username"])
            ex("UPDATE capture_tasks SET artifact_ids=? WHERE id=?", (json.dumps(json.loads(q("SELECT artifact_ids FROM capture_tasks WHERE id=?", (tid,), one=True)["artifact_ids"]) + new_ids), tid))
    except ValueError as e: return RedirectResponse(f"/capture/{tid}?msg={e}", 303)
    return RedirectResponse(f"/capture/{tid}?msg=Submitted; an ISSO will review and sign it off", 303)


# ── Pillar 169: Control Evidence Capture Plan & Task SLA Governance ─────────
def audit_capture_plan_gate() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        plans = _q("SELECT id, framework_key, ctrl_id, who_role, renew_days FROM capture_plans")
    except Exception:
        plans = []
    try:
        tasks = _q("SELECT id, framework_key, ctrl_id, assignee, due, state, artifact_ids FROM capture_tasks")
    except Exception:
        tasks = []

    closed_states = {"done", "completed", "closed"}
    open_tasks = [t for t in tasks if str(t.get("state") or "open").strip().lower() not in closed_states]
    done_tasks = [t for t in tasks if str(t.get("state") or "").strip().lower() in closed_states]

    done_no_evidence = [t for t in done_tasks if str(t.get("artifact_ids") or "[]").strip() in ("", "[]", "null")]
    overdue_tasks = [t for t in open_tasks if str(t.get("due") or "").strip() and str(t.get("due"))[:10] < today]
    unassigned_tasks = [t for t in open_tasks if not str(t.get("assignee") or "").strip()]
    weak_plans = [p for p in plans if not str(p.get("who_role") or "").strip() or int(p.get("renew_days") or 0) > 90]

    if done_no_evidence:
        findings.append({
            "id": "CAP-001", "severity": "critical",
            "title": f"{len(done_no_evidence)} completed evidence capture tasks have zero attached artifact_ids",
            "detail": f"Controls: {', '.join(str(t.get('ctrl_id') or t.get('id')) for t in done_no_evidence[:5])}",
            "recommendation": "Attach immutable evidence artifacts before marking any control capture task complete.",
        })
    if overdue_tasks:
        findings.append({
            "id": "CAP-002", "severity": "high",
            "title": f"{len(overdue_tasks)} open evidence capture tasks are past due",
            "detail": f"Controls: {', '.join(str(t.get('ctrl_id') or t.get('id')) for t in overdue_tasks[:5])}",
            "recommendation": "Collect overdue continuous-monitoring evidence to prevent audit readiness gaps.",
        })
    if unassigned_tasks:
        findings.append({
            "id": "CAP-003", "severity": "medium",
            "title": f"{len(unassigned_tasks)} open evidence capture tasks have no assignee",
            "detail": f"Task IDs: {', '.join(str(t.get('id')) for t in unassigned_tasks[:5])}",
            "recommendation": "Assign control owners to all open evidence collection tasks.",
        })
    if weak_plans:
        findings.append({
            "id": "CAP-004", "severity": "low",
            "title": f"{len(weak_plans)} capture plans lack who_role or exceed 90-day renewal cadence",
            "detail": f"Controls: {', '.join(str(p.get('ctrl_id') or p.get('id')) for p in weak_plans[:5])}",
            "recommendation": "Set responsible role and <=90-day renewal cadence on every evidence capture plan.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "capture_plan_gate",
        "title": "Control Evidence Capture Plan & Task SLA Governance",
        "framework": "FedRAMP ConMon / SOC 2 CC4.1 / NIST CA-7",
        "score": score, "grade": grade,
        "summary": {
            "capture_plans": len(plans),
            "open_tasks": len(open_tasks),
            "completed_without_evidence": len(done_no_evidence),
            "overdue_tasks": len(overdue_tasks),
            "unassigned_tasks": len(unassigned_tasks),
            "weak_plans": len(weak_plans),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_capture_plan_gate_md(res: dict) -> str:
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
        lines.append("- None. Control evidence capture tasks and plans are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/capture-plan-gate-audit")
def api_capture_plan_gate_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_capture_plan_gate()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_capture_plan_gate_md(res), media_type="text/markdown")
    return JSONResponse(res)
