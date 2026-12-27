"""ITSM Phase 1: ISO/IEC 20000-1:2018 (+Amd 1:2024) and ITIL (Version 5) aligned service management.

* Service catalogue (/services, clause 8.2.4): IT services with owner, tier, SLA policy, customer scope, linked CMDB assets,
  open incidents and active changes.
* Unified tickets (clauses 8.3.3, 8.6.1, 8.6.2): Incident (INC-0001) and Service Request (REQ-0001) keys, impact x urgency
  priority matrix, SLA response + resolution targets from sla_policies, live On Track / At Risk / Breached / Paused status
  (paused while Waiting on the customer), immutable activity timeline (itsm_events, append-only).
* Change enablement additions (clause 8.5.1): CHG-0001 keys, CAB agenda (/change/cab), maintenance window create/link,
  service links, triggering alert link, freeze warnings (rules stay in chgctl).
* Major incident war room (/tickets/{id}/war-room, clause 8.6.1 major incidents): incident commander, timeline,
  impacted services and customers, linked emergency changes, 1-click status page update.
Keys, SLA targets, SLA pause and the activity log are maintained by SQLite triggers, so every existing write path
(forms, bulk edit, automation, API) is covered without touching each caller."""
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from .. import nav as _nav
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
IMPACTS = ["High", "Medium", "Low"]          # High = widespread / whole service, Low = one user
URGENCIES = ["High", "Medium", "Low"]
MATRIX = {("High", "High"): "P1", ("High", "Medium"): "P2", ("Medium", "High"): "P2", ("High", "Low"): "P3", ("Medium", "Medium"): "P3",
          ("Low", "High"): "P3", ("Medium", "Low"): "P4", ("Low", "Medium"): "P4", ("Low", "Low"): "P4"}
TYPES = ["Incident", "Service Request"]
TIERS = ["Tier 1 - Mission critical", "Tier 2 - Business critical", "Tier 3 - Business operational", "Tier 4 - Administrative"]
SVC_STATUS = ["Degraded", "Maintenance", "Operational", "Outage", "Retired"]
WR_KINDS = ["Comms", "Decision", "Event"]
SP_STATUS = ["Identified", "Investigating", "Monitoring", "Resolved"]
STAFF = ("Network", "Server", "ISSO", "Help Desk", "PM")
DEFAULT_POLICIES = {"Standard": {"P1": (15, 240), "P2": (60, 480), "P3": (240, 1440), "P4": (480, 4320)},
                    "Mission critical": {"P1": (15, 120), "P2": (30, 240), "P3": (120, 720), "P4": (240, 2880)}}
AT_RISK = 0.75

SCHEMA = """
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT, owner_group TEXT, owner_user TEXT,
  tier TEXT, sla_policy TEXT DEFAULT 'Standard', customer_scope TEXT, status TEXT DEFAULT 'Operational', org_id INTEGER, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS service_links(id INTEGER PRIMARY KEY, service_id INTEGER NOT NULL, kind TEXT NOT NULL, ref_id INTEGER NOT NULL, ts TEXT, who TEXT,
  UNIQUE(service_id, kind, ref_id));
CREATE TABLE IF NOT EXISTS sla_policies(id INTEGER PRIMARY KEY, name TEXT NOT NULL, priority TEXT NOT NULL, response_min INTEGER, resolve_min INTEGER,
  UNIQUE(name, priority));
CREATE TABLE IF NOT EXISTS itsm_seq(prefix TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS itsm_events(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ref_id INTEGER NOT NULL, ts TEXT NOT NULL, actor TEXT, field TEXT, old TEXT, new TEXT);
CREATE TABLE IF NOT EXISTS war_room_events(id INTEGER PRIMARY KEY, ticket_id INTEGER NOT NULL, ts TEXT NOT NULL, author TEXT, kind TEXT, body TEXT, sp_incident_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_itsm_events_ref ON itsm_events(kind, ref_id);
CREATE INDEX IF NOT EXISTS ix_service_links ON service_links(kind, ref_id);
"""
TICKET_COLS = {"ticket_type": "TEXT DEFAULT 'Incident'", "ticket_key": "TEXT", "impact": "TEXT", "urgency": "TEXT", "sla_policy": "TEXT DEFAULT 'Standard'",
               "response_due": "TEXT", "responded_ts": "TEXT", "resolved_ts": "TEXT", "sla_paused_secs": "INTEGER DEFAULT 0", "sla_pause_start": "TEXT",
               "incident_commander": "TEXT", "major": "INTEGER DEFAULT 0", "alert_id": "INTEGER", "source": "TEXT", "updated_by": "TEXT"}
CHANGE_COLS = {"change_key": "TEXT", "maint_window_id": "INTEGER", "alert_id": "INTEGER"}
_LOGF = ["status", "priority", "assignee", "group_name", "ticket_type", "impact", "urgency", "incident_commander", "major", "sla_policy"]
_TARGETS_NEW_ID = (
    "UPDATE tickets SET "
    "response_due=CASE WHEN (SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN response_due "
    "ELSE datetime(created, '+' || ((SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END, "
    "due=CASE WHEN (SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN due "
    "ELSE datetime(created, '+' || ((SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END "
    "WHERE id=NEW.id;"
)
TRIGGERS = [
    "DROP TRIGGER IF EXISTS itsm_ticket_ins",
    """CREATE TRIGGER itsm_ticket_ins AFTER INSERT ON tickets BEGIN
  INSERT INTO itsm_seq(prefix, n) VALUES((CASE WHEN NEW.catalog_id IS NOT NULL OR NEW.ticket_type='Service Request' THEN 'REQ' ELSE 'INC' END), 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1;
  UPDATE tickets SET ticket_type=CASE WHEN (CASE WHEN NEW.catalog_id IS NOT NULL OR NEW.ticket_type='Service Request' THEN 'REQ' ELSE 'INC' END)='REQ' THEN 'Service Request' ELSE 'Incident' END,
    ticket_key=COALESCE(NEW.ticket_key, (CASE WHEN NEW.catalog_id IS NOT NULL OR NEW.ticket_type='Service Request' THEN 'REQ' ELSE 'INC' END) || '-' || printf('%04d', (SELECT n FROM itsm_seq WHERE prefix=(CASE WHEN NEW.catalog_id IS NOT NULL OR NEW.ticket_type='Service Request' THEN 'REQ' ELSE 'INC' END)))),
    sla_policy=COALESCE(NEW.sla_policy, 'Standard'), created=COALESCE(NEW.created, datetime('now','localtime')) WHERE id=NEW.id;
  UPDATE tickets SET response_due=CASE WHEN (SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN response_due ELSE datetime(created, '+' || ((SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END, due=CASE WHEN (SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN due ELSE datetime(created, '+' || ((SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END WHERE id=NEW.id;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by, NEW.requester), 'created', NULL, NEW.status);
END""",
    "DROP TRIGGER IF EXISTS itsm_ticket_prio",
    """CREATE TRIGGER itsm_ticket_prio AFTER UPDATE OF priority, sla_policy ON tickets WHEN NEW.priority IS NOT OLD.priority OR NEW.sla_policy IS NOT OLD.sla_policy BEGIN
  UPDATE tickets SET response_due=CASE WHEN (SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN response_due ELSE datetime(created, '+' || ((SELECT response_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END, due=CASE WHEN (SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority) IS NULL THEN due ELSE datetime(created, '+' || ((SELECT resolve_min FROM sla_policies WHERE name=COALESCE(tickets.sla_policy,'Standard') AND priority=tickets.priority)*60 + COALESCE(sla_paused_secs,0)) || ' seconds') END WHERE id=NEW.id;
END""",
    "DROP TRIGGER IF EXISTS itsm_ticket_pause",
    """CREATE TRIGGER itsm_ticket_pause AFTER UPDATE OF status ON tickets WHEN NEW.status='Waiting' AND OLD.status IS NOT 'Waiting' BEGIN
  UPDATE tickets SET sla_pause_start=datetime('now','localtime') WHERE id=NEW.id;
END""",
    "DROP TRIGGER IF EXISTS itsm_ticket_resume",
    """CREATE TRIGGER itsm_ticket_resume AFTER UPDATE OF status ON tickets WHEN OLD.status='Waiting' AND NEW.status IS NOT 'Waiting' AND OLD.sla_pause_start IS NOT NULL BEGIN
  UPDATE tickets SET sla_paused_secs=COALESCE(sla_paused_secs,0) + CAST(strftime('%s',datetime('now','localtime')) - strftime('%s',OLD.sla_pause_start) AS INTEGER),
    due=datetime(due, '+' || CAST(strftime('%s',datetime('now','localtime')) - strftime('%s',OLD.sla_pause_start) AS INTEGER) || ' seconds'),
    response_due=CASE WHEN responded_ts IS NULL THEN datetime(response_due, '+' || CAST(strftime('%s',datetime('now','localtime')) - strftime('%s',OLD.sla_pause_start) AS INTEGER) || ' seconds') ELSE response_due END,
    sla_pause_start=NULL WHERE id=NEW.id;
END""",
    "DROP TRIGGER IF EXISTS itsm_ticket_state",
    """CREATE TRIGGER itsm_ticket_state AFTER UPDATE OF status, assignee ON tickets BEGIN
  UPDATE tickets SET responded_ts=COALESCE(responded_ts, CASE WHEN NEW.assignee IS NOT NULL AND NEW.assignee<>'' OR NEW.status<>'New' THEN datetime('now','localtime') END),
    resolved_ts=CASE WHEN NEW.status IN ('Resolved','Closed') THEN COALESCE(resolved_ts, datetime('now','localtime')) ELSE NULL END WHERE id=NEW.id;
END""",
    "DROP TRIGGER IF EXISTS itsm_ticket_log",
    """CREATE TRIGGER itsm_ticket_log AFTER UPDATE ON tickets BEGIN
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'status', OLD.status, NEW.status WHERE NEW.status IS NOT OLD.status;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'priority', OLD.priority, NEW.priority WHERE NEW.priority IS NOT OLD.priority;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'assignee', OLD.assignee, NEW.assignee WHERE NEW.assignee IS NOT OLD.assignee;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'group_name', OLD.group_name, NEW.group_name WHERE NEW.group_name IS NOT OLD.group_name;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'ticket_type', OLD.ticket_type, NEW.ticket_type WHERE NEW.ticket_type IS NOT OLD.ticket_type;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'impact', OLD.impact, NEW.impact WHERE NEW.impact IS NOT OLD.impact;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'urgency', OLD.urgency, NEW.urgency WHERE NEW.urgency IS NOT OLD.urgency;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'incident_commander', OLD.incident_commander, NEW.incident_commander WHERE NEW.incident_commander IS NOT OLD.incident_commander;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'major', OLD.major, NEW.major WHERE NEW.major IS NOT OLD.major;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'ticket', NEW.id, datetime('now','localtime'), COALESCE(NEW.updated_by,'system'), 'sla_policy', OLD.sla_policy, NEW.sla_policy WHERE NEW.sla_policy IS NOT OLD.sla_policy;
END""",
    "DROP TRIGGER IF EXISTS itsm_note_log",
    """CREATE TRIGGER itsm_note_log AFTER INSERT ON ticket_notes WHEN NEW.kind IS NOT 'system' BEGIN
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('ticket', NEW.ticket_id, datetime('now','localtime'), NEW.author, 'comment', NULL, COALESCE(NEW.visibility,'internal'));
  UPDATE tickets SET responded_ts=COALESCE(responded_ts, datetime('now','localtime')) WHERE id=NEW.ticket_id AND NEW.author IS NOT requester;
END""",
    "DROP TRIGGER IF EXISTS itsm_change_ins",
    """CREATE TRIGGER itsm_change_ins AFTER INSERT ON changes BEGIN
  INSERT INTO itsm_seq(prefix, n) VALUES('CHG', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1;
  UPDATE changes SET change_key=COALESCE(NEW.change_key, 'CHG-' || printf('%04d', (SELECT n FROM itsm_seq WHERE prefix='CHG'))) WHERE id=NEW.id;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) VALUES('change', NEW.id, datetime('now','localtime'), NEW.requester, 'created', NULL, NEW.status);
END""",
    "DROP TRIGGER IF EXISTS itsm_change_log",
    """CREATE TRIGGER itsm_change_log AFTER UPDATE ON changes BEGIN
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'status', OLD.status, NEW.status WHERE NEW.status IS NOT OLD.status;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'change_type', OLD.change_type, NEW.change_type WHERE NEW.change_type IS NOT OLD.change_type;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'risk', OLD.risk, NEW.risk WHERE NEW.risk IS NOT OLD.risk;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'start', OLD.start, NEW.start WHERE NEW.start IS NOT OLD.start;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'end', OLD.end, NEW.end WHERE NEW.end IS NOT OLD.end;
  INSERT INTO itsm_events(kind, ref_id, ts, actor, field, old, new) SELECT 'change', NEW.id, datetime('now','localtime'), 'system', 'maint_window_id', OLD.maint_window_id, NEW.maint_window_id WHERE NEW.maint_window_id IS NOT OLD.maint_window_id;
END""",
    "DROP TRIGGER IF EXISTS itsm_events_noupd",
    "CREATE TRIGGER itsm_events_noupd BEFORE UPDATE ON itsm_events BEGIN SELECT RAISE(ABORT, 'itsm_events is append-only'); END",
    "DROP TRIGGER IF EXISTS itsm_events_nodel",
    "CREATE TRIGGER itsm_events_nodel BEFORE DELETE ON itsm_events BEGIN SELECT RAISE(ABORT, 'itsm_events is append-only'); END",
    "DROP TRIGGER IF EXISTS war_room_noupd",
    "CREATE TRIGGER war_room_noupd BEFORE UPDATE ON war_room_events BEGIN SELECT RAISE(ABORT, 'war_room_events is append-only'); END",
    "DROP TRIGGER IF EXISTS war_room_nodel",
    "CREATE TRIGGER war_room_nodel BEFORE DELETE ON war_room_events BEGIN SELECT RAISE(ABORT, 'war_room_events is append-only'); END",
]


def migrate():
    """Idempotent: add columns, seed SLA policies once, backfill keys in id order, (re)create triggers."""
    with conn() as c:
        c.executescript(SCHEMA)
        for t, cols in (("tickets", TICKET_COLS), ("changes", CHANGE_COLS)):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            for k, ty in cols.items():
                if k not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {k} {ty}")
        for name, pol in DEFAULT_POLICIES.items():
            for p, (r, s) in pol.items():
                c.execute("INSERT OR IGNORE INTO sla_policies(name, priority, response_min, resolve_min) VALUES(?,?,?,?)", (name, p, r, s))
        for stmt in TRIGGERS: c.execute(stmt)
        # backfill keys (existing tickets: catalog orders are Service Requests)
        c.execute("UPDATE tickets SET ticket_type='Service Request' WHERE ticket_key IS NULL AND catalog_id IS NOT NULL")
        c.execute("UPDATE tickets SET ticket_type='Incident' WHERE ticket_type IS NULL")
        for tid, ty in c.execute("SELECT id, ticket_type FROM tickets WHERE ticket_key IS NULL ORDER BY id").fetchall():
            p = "REQ" if ty == "Service Request" else "INC"
            c.execute("INSERT INTO itsm_seq(prefix, n) VALUES(?, 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1", (p,))
            n = c.execute("SELECT n FROM itsm_seq WHERE prefix=?", (p,)).fetchone()[0]
            c.execute("UPDATE tickets SET ticket_key=? WHERE id=?", (f"{p}-{n:04d}", tid))
        for (cid,) in c.execute("SELECT id FROM changes WHERE change_key IS NULL ORDER BY id").fetchall():
            c.execute("INSERT INTO itsm_seq(prefix, n) VALUES('CHG', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1")
            n = c.execute("SELECT n FROM itsm_seq WHERE prefix='CHG'").fetchone()[0]
            c.execute("UPDATE changes SET change_key=? WHERE id=?", (f"CHG-{n:04d}", cid))
        c.execute("UPDATE tickets SET response_due=datetime(created, '+' || ((SELECT response_min FROM sla_policies WHERE name='Standard' AND priority=tickets.priority)*60) || ' seconds') "
                  "WHERE response_due IS NULL AND created IS NOT NULL AND priority IN ('P1','P2','P3','P4')")


# ---------- pure helpers ----------
def priority_for(impact, urgency):
    return MATRIX.get((impact, urgency))

def _dt(s):
    try: return dt.datetime.fromisoformat(str(s)[:19]) if s else None
    except ValueError: return None

def _fmt(secs):
    secs = int(abs(secs)); d, r = divmod(secs, 86400); h, r = divmod(r, 3600); m = r // 60
    return (f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m")

def _one(target, start, done, paused_at, t_now):
    """-> (state, text) for one SLA target. state: met / breached / at_risk / on_track / paused / none"""
    tg, st = _dt(target), _dt(start)
    if not tg or not st: return ("none", "No target")
    if done:
        dn = _dt(done) or t_now
        return ("met", "Met") if dn <= tg else ("breached", "Breached by " + _fmt((dn - tg).total_seconds()))
    ref = _dt(paused_at) or t_now
    total = max((tg - st).total_seconds(), 1); left = (tg - ref).total_seconds()
    if left < 0: return ("breached", "Breached " + _fmt(-left) + " ago")
    if paused_at: return ("paused", "Paused · " + _fmt(left) + " left")
    if 1 - left / total >= AT_RISK: return ("at_risk", "At risk · " + _fmt(left) + " left")
    return ("on_track", "On track · " + _fmt(left) + " left")

LABEL = {"met": ("green", "Met"), "breached": ("red", "Breached"), "at_risk": ("yellow", "At Risk"), "on_track": ("green", "On Track"),
         "paused": ("grey", "Paused"), "none": ("grey", "No SLA")}
def sla(t, t_now=None):
    """Live SLA status for a ticket row: response + resolution targets and one overall badge."""
    t_now = t_now or dt.datetime.now()
    t = dict(t)
    closed = t.get("resolved_ts") or (t.get("closed") if t.get("status") in ("Resolved", "Closed") else None)
    paused = t.get("sla_pause_start") if t.get("status") == "Waiting" else None
    resp = _one(t.get("response_due"), t.get("created"), t.get("responded_ts"), paused, t_now)
    res = _one(t.get("due"), t.get("created"), closed, paused, t_now)
    order = ["breached", "at_risk", "paused", "on_track", "met", "none"]
    worst = min((resp[0], res[0]), key=order.index) if not closed else res[0]
    if not closed and resp[0] == "met": worst = res[0]
    cls, lab = LABEL[worst]
    return {"response": resp, "resolve": res, "state": worst, "cls": cls, "label": lab}

def key(t):
    t = dict(t or {}); return t.get("ticket_key") or f"TKT{int(t.get('id') or 0):07d}"
def ckey(c):
    c = dict(c or {}); return c.get("change_key") or f"CHG{int(c.get('id') or 0):07d}"

def is_major(t):
    return bool(t) and (t.get("major") or (t.get("priority") == "P1" and (t.get("ticket_type") or "Incident") == "Incident"))

def ticket_services(tid):
    return q("SELECT s.* FROM service_links l JOIN services s ON s.id=l.service_id WHERE l.kind='ticket' AND l.ref_id=? ORDER BY lower(s.name)", (tid,))
def change_services(cid):
    return q("SELECT s.* FROM service_links l JOIN services s ON s.id=l.service_id WHERE l.kind='change' AND l.ref_id=? ORDER BY lower(s.name)", (cid,))
def events(kind, rid):
    return q("SELECT * FROM itsm_events WHERE kind=? AND ref_id=? ORDER BY id", (kind, rid))
def services_all():
    return q("SELECT id, name, org_id, sla_policy FROM services WHERE status<>'Retired' ORDER BY lower(name)")
def change_window(c):
    c = dict(c or {})
    if not c.get("maint_window_id"): return None
    return q("SELECT * FROM maint_windows WHERE id=?", (c["maint_window_id"],), one=True)
def policy_names():
    return [r["name"] for r in q("SELECT DISTINCT name FROM sla_policies ORDER BY lower(name)")] or ["Standard"]

JINJA = {"itsm_sla": sla, "itsm_key": key, "itsm_ckey": ckey, "itsm_major": is_major, "itsm_ticket_services": ticket_services,
         "itsm_change_services": change_services, "itsm_events": events, "itsm_services": services_all, "itsm_change_window": change_window,
         "itsm_impacts": IMPACTS, "itsm_urgencies": URGENCIES, "itsm_types": TYPES}


# ---------- guards ----------
def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")

def _ticket(u, tid, write=False):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404, "Not found")
    if write and not u.get("is_platform_admin") and t.get("org_id") is not None: ten.require_org_access(u, t["org_id"], write=True)
    return t

def _service(u, sid, write=False):
    s = q("SELECT * FROM services WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404, "Not found")
    if write:
        if s.get("org_id") is None and not u.get("is_platform_admin"): raise HTTPException(403, "Global services are managed by a global administrator")
        if s.get("org_id") is not None and not u.get("is_platform_admin"): ten.require_org_access(u, s["org_id"], write=True)
    return s

def _orgs_for(u):
    rows = ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")
    if u.get("is_platform_admin"): return rows
    allowed = (ten.scope_for_user(u["username"]) or {}).get("allowed") or set()
    return [o for o in rows if o["id"] in allowed]

def link(service_id, kind, ref_id, who):
    ex("INSERT OR IGNORE INTO service_links(service_id, kind, ref_id, ts, who) VALUES(?,?,?,?,?)", (service_id, kind, ref_id, now(), who))


# ---------- service catalogue ----------
@router.get("/services", response_class=HTMLResponse)
def services_page(request: Request, msg: str = "", status: str = "", u=Depends(user)):
    _staff(u)
    sql = ("SELECT s.*, (SELECT COUNT(*) FROM service_links l WHERE l.service_id=s.id AND l.kind='asset') n_assets, "
           "(SELECT COUNT(*) FROM service_links l JOIN tickets t ON t.id=l.ref_id WHERE l.service_id=s.id AND l.kind='ticket' AND t.status NOT IN ('Resolved','Closed')) n_inc, "
           "(SELECT COUNT(*) FROM service_links l JOIN changes c ON c.id=l.ref_id WHERE l.service_id=s.id AND l.kind='change' AND c.status IN ('Pending Approval','Approved','Scheduled','In Progress')) n_chg "
           "FROM services s WHERE 1=1")
    args = []
    if status: sql += " AND s.status=?"; args.append(status)
    else: sql += " AND s.status<>'Retired'"
    rows = q(sql + " ORDER BY lower(s.name)", args)
    from ..db import GROUPS
    return render(request, "itsm_services.html", u, rows=rows, msg=msg, status=status, tiers=TIERS, statuses=SVC_STATUS, policies=policy_names(),
                  teams=sorted(g for g in GROUPS if g not in ("Admin", "Customer", "HR")), orgs=_orgs_for(u))

@router.post("/services/save")
def services_save(u=Depends(user), sid: str = Form(""), name: str = Form(...), description: str = Form(""), owner_group: str = Form(""), owner_user: str = Form(""),
                  tier: str = Form(""), sla_policy: str = Form("Standard"), customer_scope: str = Form(""), status: str = Form("Operational"), org_id: str = Form("")):
    _staff(u)
    name = name.strip()[:120]
    if not name: raise HTTPException(400, "Name is required")
    if tier and tier not in TIERS: raise HTTPException(400, "Unknown tier")
    if status not in SVC_STATUS: raise HTTPException(400, "Unknown status")
    if sla_policy not in policy_names(): raise HTTPException(400, "Unknown SLA policy")
    if org_id.strip().isdigit(): oid = ten.require_org_access(u, int(org_id), write=True) if not u.get("is_platform_admin") else int(org_id)
    elif u.get("is_platform_admin"): oid = None
    else: oid = ten.require_create_org(u, org_id)
    vals = (name, description.strip()[:4000], owner_group[:60], owner_user.strip()[:80], tier, sla_policy, customer_scope.strip()[:300], status, oid, now(), u["username"])
    if sid.isdigit():
        _service(u, int(sid), write=True)
        ex("UPDATE services SET name=?, description=?, owner_group=?, owner_user=?, tier=?, sla_policy=?, customer_scope=?, status=?, org_id=?, updated=?, who=? WHERE id=?", vals + (int(sid),))
        s = int(sid); audit(u, f"service {s} '{name}' updated (status {status})")
    else:
        s = ex("INSERT INTO services(name, description, owner_group, owner_user, tier, sla_policy, customer_scope, status, org_id, updated, who, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", vals + (now(),))
        audit(u, f"service {s} '{name}' created")
    return go(f"/services/{s}", "Service saved")

@router.get("/services/{sid}", response_class=HTMLResponse)
def service_page(request: Request, sid: int, msg: str = "", u=Depends(user)):
    _staff(u); s = _service(u, sid)
    assets = q("SELECT a.id, a.name, a.type, a.status, a.ip FROM service_links l JOIN assets a ON a.id=l.ref_id WHERE l.service_id=? AND l.kind='asset' ORDER BY lower(a.name)", (sid,))
    incs = q("SELECT t.* FROM service_links l JOIN tickets t ON t.id=l.ref_id WHERE l.service_id=? AND l.kind='ticket' AND t.status NOT IN ('Resolved','Closed') ORDER BY t.priority, t.id", (sid,))
    chgs = q("SELECT c.* FROM service_links l JOIN changes c ON c.id=l.ref_id WHERE l.service_id=? AND l.kind='change' AND c.status IN ('Draft','Pending Approval','Approved','Scheduled','In Progress') ORDER BY c.start", (sid,))
    pol = q("SELECT * FROM sla_policies WHERE name=? ORDER BY priority", (s.get("sla_policy") or "Standard",))
    have = {a["id"] for a in assets}
    cand = [a for a in q("SELECT id, name, org_id FROM assets ORDER BY lower(name)") if a["id"] not in have and (s.get("org_id") is None or a.get("org_id") == s.get("org_id"))]
    from ..db import GROUPS
    return render(request, "itsm_service.html", u, s=s, assets=assets, incs=incs, chgs=chgs, pol=pol, cand=cand, msg=msg, tiers=TIERS, statuses=SVC_STATUS,
                  policies=policy_names(), teams=sorted(g for g in GROUPS if g not in ("Admin", "Customer", "HR")), orgs=_orgs_for(u))

@router.post("/services/{sid}/assets")
async def service_assets(sid: int, request: Request, u=Depends(user)):
    _staff(u); s = _service(u, sid, write=True); f = await request.form()
    if f.get("remove", "").isdigit():
        ex("DELETE FROM service_links WHERE service_id=? AND kind='asset' AND ref_id=?", (sid, int(f["remove"]))); audit(u, f"service {sid}: unlinked asset {f['remove']}")
        return go(f"/services/{sid}", "Asset unlinked")
    n = 0
    for x in f.getlist("asset_ids"):
        if not str(x).isdigit(): continue
        a = q("SELECT id, org_id FROM assets WHERE id=?", (int(x),), one=True)
        if not a: raise HTTPException(404, "Asset not found")
        if s.get("org_id") is not None and a.get("org_id") != s["org_id"]: raise HTTPException(400, "Asset belongs to another customer")
        link(sid, "asset", a["id"], u["username"]); n += 1
    audit(u, f"service {sid}: linked {n} asset(s)")
    return go(f"/services/{sid}", f"Linked {n} asset(s)")


# ---------- tickets: classification, SLA, links ----------
@router.post("/tickets/{tid}/itsm")
def ticket_itsm(tid: int, u=Depends(user), ticket_type: str = Form(""), impact: str = Form(""), urgency: str = Form(""), service_id: str = Form(""),
                alert_id: str = Form("")):
    _staff(u); t = _ticket(u, tid, write=True)
    msg = []
    v_tt = v_tk = v_imp = v_urg = v_pri = v_sla = v_al = None
    if ticket_type in TYPES and ticket_type != t.get("ticket_type"):
        v_tt = ticket_type
        p = "REQ" if ticket_type == "Service Request" else "INC"
        ex("INSERT INTO itsm_seq(prefix, n) VALUES(?, 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1", (p,))
        n = q("SELECT n FROM itsm_seq WHERE prefix=?", (p,), one=True)["n"]
        v_tk = f"{p}-{n:04d}"; msg.append(f"reclassified {t.get('ticket_key')} as {v_tk}")
    if impact in IMPACTS and urgency in URGENCIES:
        pr = priority_for(impact, urgency)
        v_imp, v_urg, v_pri = impact, urgency, pr
        if pr != t["priority"]: msg.append(f"priority {t['priority']}→{pr} (impact {impact} × urgency {urgency})")
    if service_id.isdigit():
        s = _service(u, int(service_id))
        if t.get("org_id") is not None and s.get("org_id") not in (None, t["org_id"]): raise HTTPException(400, "Service belongs to another customer")
        link(s["id"], "ticket", tid, u["username"]); v_sla = s.get("sla_policy") or "Standard"; msg.append(f"linked service {s['name']}")
    if alert_id.isdigit():
        al = q("SELECT id FROM alerts WHERE id=?", (int(alert_id),), one=True)
        if not al: raise HTTPException(404, "Alert not found")
        v_al = al["id"]; ex("UPDATE alerts SET ticket_id=? WHERE id=?", (tid, al["id"])); msg.append(f"linked alert #{al['id']}")
    ex("UPDATE tickets SET updated_by=?, ticket_type=COALESCE(?, ticket_type), ticket_key=COALESCE(?, ticket_key), impact=COALESCE(?, impact), urgency=COALESCE(?, urgency), priority=COALESCE(?, priority), sla_policy=COALESCE(?, sla_policy), alert_id=COALESCE(?, alert_id) WHERE id=?",
       (u["username"], v_tt, v_tk, v_imp, v_urg, v_pri, v_sla, v_al, tid))
    if msg:
        ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], "; ".join(msg), "system", "internal"))
        audit(u, f"ticket {tid} classification: " + "; ".join(msg))
    return go(f"/tickets/{tid}", "Classification saved")

@router.post("/tickets/{tid}/services/{sid}/unlink")
def ticket_service_unlink(tid: int, sid: int, u=Depends(user)):
    _staff(u); _ticket(u, tid, write=True)
    ex("DELETE FROM service_links WHERE service_id=? AND kind='ticket' AND ref_id=?", (sid, tid)); audit(u, f"ticket {tid}: unlinked service {sid}")
    return go(f"/tickets/{tid}", "Service unlinked")

def after_create(tid, ticket_type=None, impact=None, urgency=None, service_id=None, alert_id=None, source=None, who=None):
    """Optional classification right after a ticket INSERT (used by /tickets/new and /tickets/quick)."""
    v_tt = v_tk = v_imp = v_urg = v_pri = v_sla = v_al = v_src = v_who = None
    if ticket_type in TYPES and ticket_type == "Service Request":
        ex("INSERT INTO itsm_seq(prefix, n) VALUES('REQ', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1")
        n = q("SELECT n FROM itsm_seq WHERE prefix='REQ'", one=True)["n"]
        v_tt, v_tk = "Service Request", f"REQ-{n:04d}"
    if impact in IMPACTS and urgency in URGENCIES:
        v_imp, v_urg, v_pri = impact, urgency, priority_for(impact, urgency)
    if service_id:
        s = q("SELECT * FROM services WHERE id=?", (service_id,), one=True)
        if s: link(s["id"], "ticket", tid, who); v_sla = s.get("sla_policy") or "Standard"
    if alert_id: v_al = alert_id
    if source: v_src = source
    if who: v_who = who
    if any(x is not None for x in (v_tt, v_tk, v_imp, v_urg, v_pri, v_sla, v_al, v_src, v_who)):
        ex("UPDATE tickets SET ticket_type=COALESCE(?, ticket_type), ticket_key=COALESCE(?, ticket_key), impact=COALESCE(?, impact), urgency=COALESCE(?, urgency), priority=COALESCE(?, priority), sla_policy=COALESCE(?, sla_policy), alert_id=COALESCE(?, alert_id), source=COALESCE(?, source), updated_by=COALESCE(?, updated_by) WHERE id=?",
           (v_tt, v_tk, v_imp, v_urg, v_pri, v_sla, v_al, v_src, v_who, tid))


# ---------- SLA policies ----------
@router.get("/itsm/sla", response_class=HTMLResponse)
def sla_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, "Admin")
    rows = q("SELECT * FROM sla_policies ORDER BY lower(name), priority")
    return render(request, "itsm_sla.html", u, rows=rows, msg=msg, matrix=MATRIX, impacts=IMPACTS, urgencies=URGENCIES)

@router.post("/itsm/sla/save")
async def sla_save(request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form()
    name = (f.get("name") or "").strip()[:60]
    if not name: raise HTTPException(400, "Policy name is required")
    for p in ("P1", "P2", "P3", "P4"):
        try: r, s = int(f.get(f"{p}_response") or 0), int(f.get(f"{p}_resolve") or 0)
        except ValueError: raise HTTPException(400, "Minutes must be whole numbers")
        if r <= 0 or s <= 0 or r > s: raise HTTPException(400, f"{p}: response and resolve must be positive and response ≤ resolve")
        ex("INSERT INTO sla_policies(name, priority, response_min, resolve_min) VALUES(?,?,?,?) ON CONFLICT(name, priority) DO UPDATE SET response_min=excluded.response_min, resolve_min=excluded.resolve_min", (name, p, r, s))
    audit(u, f"SLA policy '{name}' saved")
    return go("/itsm/sla", f"SLA policy {name} saved (applies to new tickets and priority changes)")


# ---------- major incident war room ----------
def _sp_for(tid):
    return q("SELECT * FROM sp_incidents WHERE ticket_id=? ORDER BY id DESC LIMIT 1", (tid,), one=True)

@router.get("/tickets/{tid}/war-room", response_class=HTMLResponse)
def war_room(request: Request, tid: int, msg: str = "", u=Depends(user)):
    _staff(u); t = _ticket(u, tid)
    tl = q("SELECT * FROM war_room_events WHERE ticket_id=? ORDER BY ts, id", (tid,))
    svcs = ticket_services(tid)
    org_ids = {x.get("org_id") for x in svcs + [t] if x.get("org_id") is not None}
    customers = [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)") if o["id"] in org_ids]
    scopes = sorted({s["customer_scope"] for s in svcs if s.get("customer_scope")}, key=str.casefold)
    emerg = q("SELECT c.* FROM ticket_changes x JOIN changes c ON c.id=x.change_id WHERE x.ticket_id=? AND c.change_type='Emergency' ORDER BY c.id", (tid,))
    sp = _sp_for(tid); upd = q("SELECT * FROM sp_updates WHERE incident_id=? ORDER BY id DESC", (sp["id"],)) if sp else []
    staff_users = q("SELECT username, name FROM users ORDER BY lower(username)") if u.get("is_platform_admin") else [dict(username=x["username"], name=x.get("name")) for x in __import__("app.main", fromlist=["_assignable_users"])._assignable_users(u)]
    started = _dt(t.get("created")); dur = _fmt((dt.datetime.now() - started).total_seconds()) if started else ""
    return render(request, "itsm_war_room.html", u, t=t, tl=tl, svcs=svcs, customers=customers, scopes=scopes, emerg=emerg, sp=sp, upd=upd, users=staff_users,
                  kinds=WR_KINDS, sp_status=SP_STATUS, dur=dur, msg=msg, major=is_major(t), s=sla(t))

def wr_event(tid, who, kind, body, sp_id=None):
    return ex("INSERT INTO war_room_events(ticket_id, ts, author, kind, body, sp_incident_id) VALUES(?,?,?,?,?,?)", (tid, now(), who, kind, body, sp_id))

@router.post("/tickets/{tid}/war-room/declare")
def wr_declare(tid: int, u=Depends(user)):
    _staff(u); t = _ticket(u, tid, write=True)
    if not t.get("major"):
        ex("UPDATE tickets SET major=1, updated_by=? WHERE id=?", (u["username"], tid)); wr_event(tid, u["username"], "Decision", "Major incident declared")
        audit(u, f"ticket {tid} declared major incident")
    return go(f"/tickets/{tid}/war-room", "Major incident declared")

@router.post("/tickets/{tid}/war-room/commander")
def wr_commander(tid: int, u=Depends(user), commander: str = Form("")):
    _staff(u); t = _ticket(u, tid, write=True)
    if commander and not q("SELECT 1 FROM users WHERE username=?", (commander,), one=True): raise HTTPException(400, "Unknown user")
    ex("UPDATE tickets SET incident_commander=?, updated_by=? WHERE id=?", (commander or None, u["username"], tid))
    wr_event(tid, u["username"], "Decision", f"Incident commander: {commander or '(none)'}"); audit(u, f"ticket {tid} incident commander -> {commander or '-'}")
    return go(f"/tickets/{tid}/war-room", "Incident commander set")

@router.post("/tickets/{tid}/war-room/event")
def wr_add(tid: int, u=Depends(user), kind: str = Form("Event"), body: str = Form(...)):
    _staff(u); _ticket(u, tid, write=True)
    if kind not in WR_KINDS: raise HTTPException(400, "Unknown entry type")
    body = body.strip()[:4000]
    if not body: return go(f"/tickets/{tid}/war-room", "Write something first")
    wr_event(tid, u["username"], kind, body); audit(u, f"ticket {tid} war room {kind.lower()} logged")
    return go(f"/tickets/{tid}/war-room", f"{kind} logged")

@router.post("/tickets/{tid}/war-room/status")
def wr_status(tid: int, u=Depends(user), status: str = Form("Investigating"), body: str = Form(...), public: str = Form(""), impact: str = Form("Major")):
    _staff(u); t = _ticket(u, tid, write=True)
    from . import statuspage as sp
    require(u, *sp.ROLES)
    if status not in SP_STATUS: raise HTTPException(400, "Unknown status")
    body = body.strip()[:4000]
    if not body: return go(f"/tickets/{tid}/war-room", "Write the update first")
    inc = _sp_for(tid)
    if not inc:
        if impact not in getattr(sp, "IMPACT", [impact]): impact = "Major"
        iid = ex("INSERT INTO sp_incidents(title,kind,impact,status,components,ticket_id,start,created,who,org_id,public) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                 (t["title"][:150], "incident", impact, status, "", tid, now(), now(), u["username"], t.get("org_id"), 1 if public else 0))
    else:
        iid = inc["id"]
        if public in ("0", "1"): ex("UPDATE sp_incidents SET public=? WHERE id=?", (int(public), iid))
    sp.add_update(iid, status, body, u["username"])
    wr_event(tid, u["username"], "Comms", f"Status page ({status}): {body}", iid)
    audit(u, f"ticket {tid} war room: status page incident #{iid} -> {status}")
    return go(f"/tickets/{tid}/war-room", "Update posted to the status page")


# ---------- change enablement additions ----------
CAB_GROUPS = ("Admin",)
@router.get("/change/cab", response_class=HTMLResponse)
def cab_page(request: Request, u=Depends(user)):
    _staff(u)
    from . import chgctl
    pend = q("SELECT c.*, a.group_name step_group, a.label step_label, a.step FROM changes c JOIN change_approvals a ON a.change_id=c.id AND a.decision='Pending' "
             "AND a.step=(SELECT MIN(step) FROM change_approvals WHERE change_id=c.id AND decision='Pending') WHERE c.status='Pending Approval' "
             "ORDER BY c.change_type<>'Emergency', CASE c.risk WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END, c.start")
    for c in pend:
        c["freeze"] = [f["name"] for f in (chgctl.freezes_for(c.get("start"), c.get("end")) if c.get("start") else [])]
        c["can_decide"] = bool(u.get("is_platform_admin") or c["step_group"] in (u.get("group_list") or []))
        c["blockers"] = chgctl.readiness(c)[0]
    soon = q("SELECT * FROM changes WHERE status IN ('Approved','Scheduled') AND start IS NOT NULL AND start <= datetime('now','localtime','+14 days') ORDER BY start")
    pir = q("SELECT * FROM changes WHERE pir_status='Required' ORDER BY closed_ts")
    return render(request, "itsm_cab.html", u, pend=pend, soon=soon, pir=pir)

def _chg(u, cid):
    from ..main import _change_for_write
    _change_for_write(u, cid)
    return q("SELECT * FROM changes WHERE id=?", (cid,), one=True)

@router.post("/changes/{cid}/maintenance")
def change_maint(cid: int, u=Depends(user), action: str = Form("create"), wid: str = Form("")):
    _staff(u); c = _chg(u, cid)
    from . import monv2, chgctl
    if action == "link":
        if not wid.isdigit(): raise HTTPException(400, "Pick a window")
        w = q("SELECT * FROM maint_windows WHERE id=?", (int(wid),), one=True)
        if not w and u.get("is_platform_admin"): w = (monv2.raw("SELECT * FROM maint_windows WHERE id=?", (int(wid),)) or [None])[0]
        if not w: raise HTTPException(404, "Window not found")
        if c.get("org_id") is not None and w.get("org_id") not in (None, c["org_id"]): raise HTTPException(400, "Window belongs to another customer")
        mw = w["id"]; txt = f"linked maintenance window #{mw} '{w['name']}'"
    elif action == "unlink":
        ex("UPDATE changes SET maint_window_id=NULL WHERE id=?", (cid,)); chgctl.sysnote(cid, u["username"], "maintenance window unlinked")
        audit(u, f"change {cid}: maintenance window unlinked"); return go(f"/changes/{cid}", "Maintenance window unlinked")
    else:
        if not c.get("start") or not c.get("end"): return go(f"/changes/{cid}", "Set the planned start and end first")
        aids = [r["ref_id"] for r in q("SELECT ref_id FROM change_items WHERE change_id=? AND kind='asset'", (cid,))] if _has_items() else []
        if aids: scope, oid = "devices", ""
        elif c.get("org_id") is not None: scope, oid = "customer", str(c["org_id"])
        else: scope, oid = "global", ""
        mw = monv2.save_window(u, f"{ckey(c)} {c['title']}"[:120], scope, oid, aids, c["start"], c["end"], "none", f"Change {ckey(c)}")
        txt = f"created maintenance window #{mw} ({scope}) for the change window"
    ex("UPDATE changes SET maint_window_id=? WHERE id=?", (mw, cid)); chgctl.sysnote(cid, u["username"], txt); audit(u, f"change {cid}: {txt}")
    return go(f"/changes/{cid}", txt[0].upper() + txt[1:])

def _has_items():
    return bool(q("SELECT name FROM sqlite_master WHERE type='table' AND name='change_items'", one=True))

@router.post("/changes/{cid}/itsm")
def change_itsm(cid: int, u=Depends(user), service_id: str = Form(""), alert_id: str = Form(""), unlink_service: str = Form("")):
    _staff(u); c = _chg(u, cid)
    from . import chgctl
    msg = []
    if unlink_service.isdigit():
        ex("DELETE FROM service_links WHERE service_id=? AND kind='change' AND ref_id=?", (int(unlink_service), cid)); msg.append(f"unlinked service #{unlink_service}")
    if service_id.isdigit():
        s = _service(u, int(service_id))
        if c.get("org_id") is not None and s.get("org_id") not in (None, c["org_id"]): raise HTTPException(400, "Service belongs to another customer")
        link(s["id"], "change", cid, u["username"]); msg.append(f"linked service {s['name']}")
    if alert_id.isdigit():
        if not q("SELECT id FROM alerts WHERE id=?", (int(alert_id),), one=True): raise HTTPException(404, "Alert not found")
        ex("UPDATE changes SET alert_id=? WHERE id=?", (int(alert_id), cid)); msg.append(f"linked triggering alert #{alert_id}")
    if msg: chgctl.sysnote(cid, u["username"], "; ".join(msg)); audit(u, f"change {cid}: " + "; ".join(msg))
    return go(f"/changes/{cid}", "; ".join(msg).capitalize() or "Nothing changed")


# ── Pillar 148: ITSM Service Catalog Ownership & SLA Policy Governance ────────

def audit_itsm_service_sla_governance(*, top_n: int = 25) -> dict:
    """Audit services and sla_policies for services missing owner_group/owner_user, degraded/outage services, and missing P1 SLA policies."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        svcs = [dict(r) for r in q("SELECT id, name, owner_group, owner_user, tier, sla_policy, status FROM services LIMIT 500")]
    except Exception:
        svcs = []
    try:
        slas = [dict(r) for r in q("SELECT id, name, priority, response_min, resolve_min FROM sla_policies LIMIT 500")]
    except Exception:
        slas = []
    unowned = [x for x in svcs if not (x.get("owner_group") or "").strip() and not (x.get("owner_user") or "").strip()]
    degraded = [x for x in svcs if (x.get("status") or "").lower() in ("degraded", "outage", "major_outage", "down")]
    bad_sla = [p for p in slas if int(p.get("response_min") or 0) <= 0 or int(p.get("resolve_min") or 0) <= 0]
    findings = []
    for x in degraded[:top_n]:
        findings.append({
            "severity": "high",
            "category": "itsm_service_degraded_or_down",
            "service_id": x.get("id"),
            "detail": f"ITSM service '{x.get('name')}' (#{x.get('id')}) is currently '{x.get('status')}'.",
        })
    for x in unowned[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "itsm_service_missing_owner",
            "service_id": x.get("id"),
            "detail": f"ITSM service '{x.get('name')}' (#{x.get('id')}) has neither owner_group nor owner_user.",
        })
    for p_row in bad_sla[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "itsm_sla_policy_incomplete",
            "sla_id": p_row.get("id"),
            "detail": f"SLA policy '{p_row.get('name')}' ({p_row.get('priority')}) has invalid response/resolve thresholds.",
        })
    score = 100
    score -= min(40, len(degraded) * 20)
    score -= min(35, len(unowned) * 15)
    score -= min(25, len(bad_sla) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.itsm_service_sla_governance.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_services": len(svcs),
            "unowned_services": len(unowned),
            "degraded_services": len(degraded),
            "incomplete_sla_policies": len(bad_sla),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/itsm-service-sla-governance-audit")
def api_itsm_service_sla_governance_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_itsm_service_sla_governance(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# ITSM Service Catalog Ownership & SLA Governance ({data['grade']} / {data['score']})",
            f"- Services: {sm['total_services']} (degraded {sm['degraded_services']}, unowned {sm['unowned_services']}) | Incomplete SLAs: {sm['incomplete_sla_policies']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
