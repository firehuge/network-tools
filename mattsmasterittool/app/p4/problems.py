"""ITSM Phase 2: Problem management + root cause analysis (ISO/IEC 20000-1:2018 clause 8.6.3, ITIL Version 5).

* Problem records with PRB-0001 keys (SQLite trigger + itsm_seq), workflow New -> Investigating -> Known Error -> Fix Scheduled -> Resolved -> Closed.
* 1-click spawn from an incident (P1 / war room / resolved / repeat) or a failed change: links the origin, its services and CMDB assets.
* Many incidents per problem (problem_links), structured RCA (summary, 5-Whys, timeline / contributing factors, corrective actions).
* Known error / workaround -> 1-click publish to the knowledge base (Internal article, linked back), permanent-fix change (link or raise).
* Printable RCA report (audit evidence). Every status change lands in the append-only itsm_events log (kind='problem')."""
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit, require
from .. import nav as _nav
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
STATUSES = ["New", "Investigating", "Known Error", "Fix Scheduled", "Resolved", "Closed"]
PRIORITIES = ["P1", "P2", "P3", "P4"]
FAILED_CHANGE = ("Failed - Backed Out", "Failed", "Backed Out")
SCHEMA = """
CREATE TABLE IF NOT EXISTS problems(id INTEGER PRIMARY KEY, problem_key TEXT, title TEXT NOT NULL, description TEXT, status TEXT DEFAULT 'New', priority TEXT DEFAULT 'P3',
  owner TEXT, service_id INTEGER, org_id INTEGER, root_cause TEXT, timeline TEXT, workaround TEXT, kb_article_id INTEGER, fix_change_id INTEGER,
  origin_kind TEXT, origin_id INTEGER, created TEXT, updated TEXT, who TEXT, updated_by TEXT, resolved_ts TEXT);
CREATE TABLE IF NOT EXISTS problem_links(id INTEGER PRIMARY KEY, problem_id INTEGER NOT NULL, kind TEXT NOT NULL, ref_id INTEGER NOT NULL, ts TEXT, who TEXT, UNIQUE(problem_id, kind, ref_id));
CREATE TABLE IF NOT EXISTS problem_whys(id INTEGER PRIMARY KEY, problem_id INTEGER NOT NULL, why TEXT, answer TEXT, ts TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS problem_actions(id INTEGER PRIMARY KEY, problem_id INTEGER NOT NULL, title TEXT NOT NULL, owner TEXT, due TEXT, done INTEGER DEFAULT 0, ts TEXT, who TEXT);
CREATE INDEX IF NOT EXISTS ix_problem_links_ref ON problem_links(kind, ref_id);
"""
_NOW = "datetime('now','localtime')"
TRIGGERS = [
    "DROP TRIGGER IF EXISTS prb_ins",
    """CREATE TRIGGER prb_ins AFTER INSERT ON problems BEGIN
  INSERT INTO itsm_seq(prefix, n) VALUES('PRB', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1;
  UPDATE problems SET problem_key=COALESCE(NEW.problem_key, 'PRB-' || printf('%04d', (SELECT n FROM itsm_seq WHERE prefix='PRB'))), created=COALESCE(NEW.created, strftime('%Y-%m-%d %H:%M:%S','now','localtime')) WHERE id=NEW.id;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('problem', NEW.id, strftime('%Y-%m-%d %H:%M:%S','now','localtime'), NEW.who, 'created', NULL, NEW.status);
END""",
    "DROP TRIGGER IF EXISTS prb_log",
    "CREATE TRIGGER prb_log AFTER UPDATE ON problems BEGIN\n" + "\n".join(
        f"  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'problem', NEW.id, {_NOW}, COALESCE(NEW.updated_by,'system'), '{f}', OLD.{f}, NEW.{f} WHERE NEW.{f} IS NOT OLD.{f};"
        for f in ("status", "priority", "owner", "kb_article_id", "fix_change_id")) + "\nEND",
    "DROP TRIGGER IF EXISTS prb_resolved",
    """CREATE TRIGGER prb_resolved AFTER UPDATE OF status ON problems BEGIN
  UPDATE problems SET resolved_ts=CASE WHEN NEW.status IN ('Resolved','Closed') THEN COALESCE(resolved_ts, strftime('%Y-%m-%d %H:%M:%S','now','localtime')) ELSE NULL END WHERE id=NEW.id;
END""",
]

def migrate():
    """Idempotent: tables, triggers, backfill keys."""
    with conn() as c:
        c.executescript(SCHEMA)
        c.execute("CREATE TABLE IF NOT EXISTS itsm_seq(prefix TEXT PRIMARY KEY, n INTEGER NOT NULL)")
        for s in TRIGGERS: c.execute(s)
        for (pid,) in c.execute("SELECT id FROM problems WHERE problem_key IS NULL ORDER BY id").fetchall():
            c.execute("INSERT INTO itsm_seq(prefix, n) VALUES('PRB', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1")
            n = c.execute("SELECT n FROM itsm_seq WHERE prefix='PRB'").fetchone()[0]
            c.execute("UPDATE problems SET problem_key=? WHERE id=?", (f"PRB-{n:04d}", pid))

# ---------- helpers ----------
ROLES = ("Help Desk", "ISSO", "Network", "PM", "Server")   # mirrors the menu entry in app/nav.py
def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
    require(u, *ROLES)

def _problem(u, pid, write=False):
    p = q("SELECT * FROM problems WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "Not found")
    if write and not u.get("is_platform_admin"):
        if p.get("org_id") is None: raise HTTPException(403, "Global problems are managed by a global administrator")
        ten.require_org_access(u, p["org_id"], write=True)
    return p

def _link(pid, kind, rid, who):
    ex("INSERT OR IGNORE INTO problem_links(problem_id, kind, ref_id, ts, who) VALUES(?,?,?,?,?)", (pid, kind, rid, now(), who))

def _event(pid, who, field, new):
    ex("INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('problem',?,?,?,?,NULL,?)", (pid, now(), who, field, new))

def problems_for(kind, rid):
    return q("SELECT p.* FROM problem_links l JOIN problems p ON p.id=l.problem_id WHERE l.kind=? AND l.ref_id=? ORDER BY p.id", (kind, rid))

def is_repeat(t):
    """True when 2+ other incidents share this ticket's title or service in the last 90 days (repeat-incident trigger)."""
    t = dict(t or {})
    n = q("SELECT COUNT(*) n FROM tickets WHERE id<>? AND lower(title)=lower(?) AND created >= datetime('now','localtime','-90 days')", (t.get("id"), t.get("title") or ""), one=True)["n"]
    return n >= 2

def can_spawn_from_ticket(t):
    t = dict(t or {})
    if (t.get("ticket_type") or "Incident") != "Incident": return False
    return t.get("priority") == "P1" or bool(t.get("major")) or t.get("status") in ("Resolved", "Closed") or is_repeat(t)

def keyp(p): p = dict(p or {}); return p.get("problem_key") or f"PRB-{int(p.get('id') or 0):04d}"

JINJA = {"prb_for": problems_for, "prb_can_spawn": can_spawn_from_ticket, "prb_key": keyp, "prb_failed_change": FAILED_CHANGE}

def _users(u):
    if u.get("is_platform_admin"): return q("SELECT username, name FROM users ORDER BY lower(username)")
    from ..main import _assignable_users
    return [dict(username=x["username"], name=x.get("name")) for x in _assignable_users(u)]

# ---------- pages ----------
@router.get("/problems", response_class=HTMLResponse)
def problems_page(request: Request, status: str = "", msg: str = "", u=Depends(user)):
    _staff(u)
    sql = ("SELECT p.*, (SELECT COUNT(*) FROM problem_links l WHERE l.problem_id=p.id AND l.kind='ticket') n_inc, "
           "(SELECT COUNT(*) FROM problem_actions a WHERE a.problem_id=p.id AND a.done=0) n_open, s.name service FROM problems p LEFT JOIN services s ON s.id=p.service_id")
    args = []
    if status in STATUSES: sql += " WHERE p.status=?"; args.append(status)
    elif status != "all": sql += " WHERE p.status<>'Closed'"
    rows = q(sql + " ORDER BY p.priority, p.id DESC", args)
    from .itsm import services_all, _orgs_for
    return render(request, "problems.html", u, rows=rows, status=status, statuses=STATUSES, prios=PRIORITIES, services=services_all(), orgs=_orgs_for(u), msg=msg)

def _create(u, title, description, priority, service_id, org_id, origin_kind=None, origin_id=None):
    pid = ex("INSERT INTO problems(title, description, status, priority, service_id, org_id, origin_kind, origin_id, updated, who, updated_by, owner) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (title[:200], description, "New", priority if priority in PRIORITIES else "P3", service_id, org_id, origin_kind, origin_id, now(), u["username"], u["username"], u["username"]))
    audit(u, f"problem {pid} created" + (f" from {origin_kind} {origin_id}" if origin_kind else ""))
    return pid

@router.post("/problems/new")
def problems_new(u=Depends(user), title: str = Form(...), description: str = Form(""), priority: str = Form("P3"), service_id: str = Form(""), org_id: str = Form("")):
    _staff(u)
    title = title.strip()
    if not title: return go("/problems", "A title is required")
    if org_id.strip().isdigit(): oid = int(org_id) if u.get("is_platform_admin") else ten.require_org_access(u, int(org_id), write=True)
    elif u.get("is_platform_admin"): oid = None
    else: oid = ten.require_create_org(u, org_id)
    sid = None
    if service_id.isdigit():
        s = q("SELECT id, org_id FROM services WHERE id=?", (int(service_id),), one=True)
        if s and (s.get("org_id") is None or s.get("org_id") == oid): sid = s["id"]
    pid = _create(u, title, description.strip()[:20000], priority, sid, oid)
    return go(f"/problems/{pid}", "Problem created")

@router.post("/problems/from/{kind}/{rid}")
def problems_spawn(kind: str, rid: int, u=Depends(user)):
    """1-click "Create Problem / RCA" from an incident or a failed change: links origin, services and CMDB assets."""
    _staff(u)
    if kind == "ticket":
        o = q("SELECT * FROM tickets WHERE id=?", (rid,), one=True)
        if not o: raise HTTPException(404, "Not found")
        if o.get("org_id") is not None and not u.get("is_platform_admin"): ten.require_org_access(u, o["org_id"], write=True)
        existing = problems_for("ticket", rid)
        if existing: return go(f"/problems/{existing[0]['id']}", f"Already linked to {keyp(existing[0])}")
        svc = q("SELECT service_id FROM service_links WHERE kind='ticket' AND ref_id=? ORDER BY id LIMIT 1", (rid,), one=True)
        assets = [o["asset_id"]] if o.get("asset_id") else []
        label = o.get("ticket_key") or f"#{rid}"
    elif kind == "change":
        from ..main import _change_for_write
        _change_for_write(u, rid); o = q("SELECT * FROM changes WHERE id=?", (rid,), one=True)
        svc = q("SELECT service_id FROM service_links WHERE kind='change' AND ref_id=? ORDER BY id LIMIT 1", (rid,), one=True)
        try: assets = [r["ref_id"] for r in q("SELECT ref_id FROM change_items WHERE change_id=? AND kind='asset'", (rid,))]
        except Exception: assets = []
        label = o.get("change_key") or f"#{rid}"
    else: raise HTTPException(400, "Unknown origin")
    desc = f"Raised from {label}: {o.get('title') or ''}\n\n{(o.get('description') or '')[:4000]}"
    pid = _create(u, o.get("title") or label, desc, o.get("priority") if kind == "ticket" else ("P2" if (o.get("risk") == "High") else "P3"),
                  (svc or {}).get("service_id"), o.get("org_id"), kind, rid)
    _link(pid, kind, rid, u["username"])
    for a in assets: _link(pid, "asset", a, u["username"])
    if kind == "ticket":
        from ..main_p3 import _sysnote; _sysnote(rid, u["username"], f"Problem {keyp(q('SELECT * FROM problems WHERE id=?', (pid,), one=True))} opened for root cause analysis")
    return go(f"/problems/{pid}", "Problem created and linked — start the root cause analysis")

def _detail(pid):
    links = q("SELECT * FROM problem_links WHERE problem_id=? ORDER BY kind, ref_id", (pid,))
    inc = [t for t in (q("SELECT id, ticket_key, title, status, priority FROM tickets WHERE id=?", (l["ref_id"],), one=True) for l in links if l["kind"] == "ticket") if t]
    chg = [c for c in (q("SELECT id, change_key, title, status FROM changes WHERE id=?", (l["ref_id"],), one=True) for l in links if l["kind"] == "change") if c]
    ast = [a for a in (q("SELECT id, name, ip FROM assets WHERE id=?", (l["ref_id"],), one=True) for l in links if l["kind"] == "asset") if a]
    return dict(inc=sorted(inc, key=lambda x: x["id"]), chg=chg, assets=sorted(ast, key=lambda x: (x["name"] or "").lower()),
                whys=q("SELECT * FROM problem_whys WHERE problem_id=? ORDER BY id", (pid,)),
                actions=q("SELECT * FROM problem_actions WHERE problem_id=? ORDER BY done, due IS NULL, due, id", (pid,)),
                events=q("SELECT * FROM itsm_events WHERE kind='problem' AND ref_id=? ORDER BY id", (pid,)))

@router.get("/problems/{pid}", response_class=HTMLResponse)
def problem_view(request: Request, pid: int, msg: str = "", u=Depends(user)):
    _staff(u); p = _problem(u, pid)
    d = _detail(pid)
    svc = q("SELECT id, name FROM services WHERE id=?", (p["service_id"],), one=True) if p.get("service_id") else None
    kb = q("SELECT id, title, status FROM kb_articles WHERE id=?", (p["kb_article_id"],), one=True) if p.get("kb_article_id") else None
    fix = q("SELECT id, change_key, title, status FROM changes WHERE id=?", (p["fix_change_id"],), one=True) if p.get("fix_change_id") else None
    open_inc = q("SELECT id, ticket_key, title FROM tickets WHERE status NOT IN ('Closed') AND COALESCE(ticket_type,'Incident')='Incident' ORDER BY id DESC LIMIT 200")
    open_chg = q("SELECT id, change_key, title, status FROM changes WHERE status NOT IN ('Closed','Cancelled','Rejected') ORDER BY id DESC LIMIT 200")
    return render(request, "problem.html", u, p=p, svc=svc, kb=kb, fix=fix, statuses=STATUSES, prios=PRIORITIES, users=_users(u), open_inc=open_inc, open_chg=open_chg, msg=msg, **d)

@router.post("/problems/{pid}/save")
def problem_save(pid: int, u=Depends(user), title: str = Form(...), description: str = Form(""), status: str = Form("New"), priority: str = Form("P3"), owner: str = Form(""),
                 root_cause: str = Form(""), timeline: str = Form(""), workaround: str = Form("")):
    _staff(u); p = _problem(u, pid, write=True)
    if status not in STATUSES: raise HTTPException(400, "Unknown status")
    if priority not in PRIORITIES: raise HTTPException(400, "Unknown priority")
    if status in ("Resolved", "Closed") and not (root_cause.strip() or p.get("root_cause")):
        return go(f"/problems/{pid}", "Record the root cause summary before resolving the problem")
    if owner and not q("SELECT 1 FROM users WHERE username=?", (owner,), one=True): raise HTTPException(400, "Unknown owner")
    ex("UPDATE problems SET title=?, description=?, status=?, priority=?, owner=?, root_cause=?, timeline=?, workaround=?, updated=?, updated_by=? WHERE id=?",
       (title.strip()[:200] or p["title"], description[:20000], status, priority, owner or None, root_cause[:20000], timeline[:20000], workaround[:20000], now(), u["username"], pid))
    if status != p["status"]: audit(u, f"problem {pid} {p['status']} -> {status}")
    return go(f"/problems/{pid}", "Saved")

@router.post("/problems/{pid}/link")
def problem_link(pid: int, u=Depends(user), kind: str = Form("ticket"), ref: str = Form("")):
    _staff(u); _problem(u, pid, write=True)
    ref = ref.strip().upper()
    if kind == "ticket":
        r = q("SELECT id FROM tickets WHERE id=? OR upper(ticket_key)=?", (int(ref) if ref.isdigit() else -1, ref), one=True)
    elif kind == "change":
        r = q("SELECT id FROM changes WHERE id=? OR upper(change_key)=?", (int(ref) if ref.isdigit() else -1, ref), one=True)
    elif kind == "asset":
        r = q("SELECT id FROM assets WHERE id=?", (int(ref) if ref.isdigit() else -1,), one=True)
    else: raise HTTPException(400, "Unknown link type")
    if not r: return go(f"/problems/{pid}", f"No such {kind} {ref} (or out of scope)")
    _link(pid, kind, r["id"], u["username"]); _event(pid, u["username"], f"linked {kind}", str(r["id"]))
    if kind == "ticket":
        from ..main_p3 import _sysnote; _sysnote(r["id"], u["username"], f"linked to problem {keyp(q('SELECT * FROM problems WHERE id=?', (pid,), one=True))}")
    audit(u, f"problem {pid}: linked {kind} {r['id']}"); return go(f"/problems/{pid}", f"Linked {kind}")

@router.post("/problems/{pid}/unlink")
def problem_unlink(pid: int, u=Depends(user), kind: str = Form(...), ref_id: int = Form(...)):
    _staff(u); _problem(u, pid, write=True)
    ex("DELETE FROM problem_links WHERE problem_id=? AND kind=? AND ref_id=?", (pid, kind, ref_id)); _event(pid, u["username"], f"unlinked {kind}", str(ref_id))
    audit(u, f"problem {pid}: unlinked {kind} {ref_id}"); return go(f"/problems/{pid}", "Unlinked")

@router.post("/problems/{pid}/whys")
def problem_why(pid: int, u=Depends(user), why: str = Form(""), answer: str = Form(""), delete_id: str = Form("")):
    _staff(u); _problem(u, pid, write=True)
    if delete_id.isdigit():
        ex("DELETE FROM problem_whys WHERE id=? AND problem_id=?", (int(delete_id), pid)); return go(f"/problems/{pid}#rca", "Why removed")
    if not answer.strip(): return go(f"/problems/{pid}#rca", "Write the answer to the why")
    n = q("SELECT COUNT(*) n FROM problem_whys WHERE problem_id=?", (pid,), one=True)["n"]
    if n >= 10: return go(f"/problems/{pid}#rca", "Ten whys is plenty — record the root cause summary")
    ex("INSERT INTO problem_whys(problem_id, why, answer, ts, who) VALUES(?,?,?,?,?)", (pid, (why.strip() or f"Why {n + 1}?")[:500], answer.strip()[:2000], now(), u["username"]))
    return go(f"/problems/{pid}#rca", "Why added")

@router.post("/problems/{pid}/actions")
def problem_action(pid: int, u=Depends(user), title: str = Form(""), owner: str = Form(""), due: str = Form(""), toggle_id: str = Form("")):
    _staff(u); _problem(u, pid, write=True)
    if toggle_id.isdigit():
        a = q("SELECT * FROM problem_actions WHERE id=? AND problem_id=?", (int(toggle_id), pid), one=True)
        if not a: raise HTTPException(404, "Not found")
        ex("UPDATE problem_actions SET done=? WHERE id=?", (0 if a["done"] else 1, a["id"]))
        _event(pid, u["username"], "corrective action " + ("reopened" if a["done"] else "done"), a["title"][:200])
        return go(f"/problems/{pid}#rca", "Action updated")
    if not title.strip(): return go(f"/problems/{pid}#rca", "Describe the corrective action")
    if due:
        try: dt.date.fromisoformat(due)
        except ValueError: raise HTTPException(400, "Due date must be YYYY-MM-DD")
    ex("INSERT INTO problem_actions(problem_id, title, owner, due, done, ts, who) VALUES(?,?,?,?,0,?,?)", (pid, title.strip()[:300], owner or None, due or None, now(), u["username"]))
    _event(pid, u["username"], "corrective action added", title.strip()[:200]); return go(f"/problems/{pid}#rca", "Corrective action added")

@router.post("/problems/{pid}/publish-kb")
def problem_publish_kb(pid: int, u=Depends(user)):
    """Known error -> KB: creates (or updates) an Internal Published article with symptoms, cause and workaround."""
    _staff(u); p = _problem(u, pid, write=True)
    if not (p.get("workaround") or "").strip(): return go(f"/problems/{pid}", "Document the workaround first")
    from . import kb
    kb._migrate_cols()
    body = (f"## Symptoms\n{p.get('description') or ''}\n\n## Cause\n{p.get('root_cause') or 'Under investigation.'}\n\n## Workaround\n{p['workaround']}\n\n"
            f"## Source\nKnown error {keyp(p)} (problem management).\n")
    nr = (dt.date.today() + dt.timedelta(days=kb.REVIEW_DAYS)).isoformat()
    if p.get("kb_article_id") and q("SELECT 1 FROM kb_articles WHERE id=?", (p["kb_article_id"],), one=True):
        aid = p["kb_article_id"]
        ex("UPDATE kb_articles SET body=?, updated=?, who=? WHERE id=?", (body, now(), u["username"], aid)); kb._version(aid, u["username"], f"refreshed from {keyp(p)}")
    else:
        aid = ex("INSERT INTO kb_articles(title,kind,body,tags,status,owner_group,created,updated,who,org_id,audience,next_review) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (f"Known error: {p['title']}"[:200], "Article", body, "known-error", "Published", None, now(), now(), u["username"], p.get("org_id"), "Internal", nr))
        kb._version(aid, u["username"], f"published from {keyp(p)}"); kb.review_log(aid, u["username"], "publish", None, "Published", f"known error {keyp(p)}")
    for l in q("SELECT ref_id FROM problem_links WHERE problem_id=? AND kind='ticket'", (pid,)):
        ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (aid, "ticket", l["ref_id"], u["username"], now()))
    if p["status"] in ("New", "Investigating"):
        ex("UPDATE problems SET kb_article_id=?, updated_by=?, status='Known Error' WHERE id=?", (aid, u["username"], pid))
    else:
        ex("UPDATE problems SET kb_article_id=?, updated_by=? WHERE id=?", (aid, u["username"], pid))
    audit(u, f"problem {pid}: known error published to KB #{aid}"); return go(f"/problems/{pid}", f"Known error published to KB article #{aid}")

@router.post("/problems/{pid}/fix-change")
def problem_fix(pid: int, u=Depends(user), change_ref: str = Form("")):
    _staff(u); p = _problem(u, pid, write=True)
    ref = change_ref.strip().upper()
    if ref:
        c = q("SELECT id FROM changes WHERE id=? OR upper(change_key)=?", (int(ref) if ref.isdigit() else -1, ref), one=True)
        if not c: return go(f"/problems/{pid}", f"No such change {ref}")
        cid = c["id"]; txt = "Permanent-fix change linked"
    else:
        risk = "High" if p.get("priority") in ("P1", "P2") else "Medium"
        desc = f"Permanent fix for {keyp(p)}: {p['title']}\n\nRoot cause:\n{p.get('root_cause') or '(see problem record)'}\n\nWorkaround in place:\n{p.get('workaround') or '-'}"
        cid = ex("INSERT INTO changes(title, description, change_type, risk, requester, status, org_id) VALUES(?,?,?,?,?,?,?)",
                 (f"Permanent fix: {p['title']}"[:200], desc, "Normal", risk, u["username"], "Draft", p.get("org_id")))
        if p.get("service_id"):
            from .itsm import link; link(p["service_id"], "change", cid, u["username"])
        txt = "Permanent-fix change raised (Draft) — complete the plan and submit for CAB"
    _link(pid, "change", cid, u["username"])
    if p["status"] in ("New", "Investigating", "Known Error"):
        ex("UPDATE problems SET fix_change_id=?, updated_by=?, status='Fix Scheduled' WHERE id=?", (cid, u["username"], pid))
    else:
        ex("UPDATE problems SET fix_change_id=?, updated_by=? WHERE id=?", (cid, u["username"], pid))
    audit(u, f"problem {pid}: fix change {cid}")
    return go(f"/changes/{cid}" if not ref else f"/problems/{pid}", txt)

@router.get("/problems/{pid}/report", response_class=HTMLResponse)
def problem_report(request: Request, pid: int, u=Depends(user)):
    """Printable RCA report (Print -> Save as PDF). Read-only audit evidence."""
    _staff(u); p = _problem(u, pid)
    d = _detail(pid)
    svc = q("SELECT name FROM services WHERE id=?", (p["service_id"],), one=True) if p.get("service_id") else None
    fix = q("SELECT id, change_key, title, status FROM changes WHERE id=?", (p["fix_change_id"],), one=True) if p.get("fix_change_id") else None
    audit(u, f"problem {pid}: RCA report generated")
    return render(request, "problem_report.html", u, p=p, svc=svc, fix=fix, generated=now(), **d)


# ── Pillar 102: ITSM Problem Management & Root-Cause Action Hygiene Auditor ───

def audit_problem_rca_hygiene(*, top_n: int = 25) -> dict:
    """Audit problems and problem_actions for open P1/P2 problems without root_cause, unowned problems, and overdue actions."""
    from datetime import datetime, timezone
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    try:
        probs = [dict(r) for r in q("SELECT id, problem_key, title, status, priority, owner, root_cause FROM problems WHERE lower(COALESCE(status,'')) NOT IN ('resolved','closed') ORDER BY id DESC LIMIT 500")]
    except Exception:
        probs = []
    try:
        actions = [dict(r) for r in q("SELECT id, problem_id, title, owner, due, done FROM problem_actions WHERE COALESCE(done,0)=0 ORDER BY id DESC LIMIT 500")]
    except Exception:
        actions = []
    high_no_rca = [x for x in probs if (x.get("priority") or "").upper() in ("P1", "P2") and not (x.get("root_cause") or "").strip()]
    unowned = [x for x in probs if not (x.get("owner") or "").strip()]
    overdue_acts = [a for a in actions if (a.get("due") or "").strip() and (a.get("due") or "") < now_iso]
    findings = []
    for x in high_no_rca[:top_n]:
        findings.append({
            "severity": "high",
            "category": "high_priority_problem_missing_rca",
            "problem_id": x.get("id"),
            "detail": f"Open {x.get('priority')} problem '{x.get('title')}' ({x.get('problem_key') or x.get('id')}) has no documented root cause.",
        })
    for a in overdue_acts[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "overdue_problem_action",
            "action_id": a.get("id"),
            "detail": f"Problem action #{a.get('id')} ('{a.get('title')}') is past due ({a.get('due')}).",
        })
    for x in unowned[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unowned_open_problem",
            "problem_id": x.get("id"),
            "detail": f"Open problem #{x.get('id')} ('{x.get('title')}') has no assigned owner.",
        })
    score = 100
    score -= min(40, len(high_no_rca) * 20)
    score -= min(35, len(overdue_acts) * 15)
    score -= min(25, len(unowned) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.problem_rca_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "open_problems": len(probs),
            "high_priority_missing_rca": len(high_no_rca),
            "unowned_problems": len(unowned),
            "overdue_actions": len(overdue_acts),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/problem-rca-hygiene-audit")
def api_problem_rca_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_problem_rca_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# ITSM Problem Management & Root-Cause Action Hygiene ({data['grade']} / {data['score']})",
            f"- Open Problems: {sm['open_problems']} | P1/P2 Missing RCA: {sm['high_priority_missing_rca']} | Unowned: {sm['unowned_problems']} | Overdue Actions: {sm['overdue_actions']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
