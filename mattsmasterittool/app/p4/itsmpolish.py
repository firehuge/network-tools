"""Service desk polish: visual workflow progress bars, work notes vs customer comments on changes, standard change
template categories, change calendar conflict badges and the "My group's unassigned" queue with one-click claim.

Builds on the existing ITSM pieces instead of duplicating them: ticket notes already carry internal / customer visibility,
standard change models (/change/models) already pre-authorize Standard changes, the change schedule (/calendar) already
shows freezes, and the change record already warns about overlapping changes on the same items."""
import json
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, audit
from .. import nav as _nav
from ..main_p2 import go

router = APIRouter()

# ---------------- schema ----------------
def migrate():
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(change_notes)")]
        if cols and "visibility" not in cols:
            c.execute("ALTER TABLE change_notes ADD COLUMN visibility TEXT DEFAULT 'internal'")
        mcols = [r[1] for r in c.execute("PRAGMA table_info(change_models)")]
        if mcols:
            if "org_id" not in mcols: c.execute("ALTER TABLE change_models ADD COLUMN org_id INTEGER")
            if "category" not in mcols: c.execute("ALTER TABLE change_models ADD COLUMN category TEXT")
            due = (dt.date.today() + dt.timedelta(days=365)).isoformat()
            for n, cat, d, ip, bo, tp, g in EXAMPLE_TEMPLATES:
                if not c.execute("SELECT 1 FROM change_models WHERE name=?", (n,)).fetchone():
                    c.execute("INSERT INTO change_models(name,description,impl_plan,backout,test_plan,owner_group,status,created_by,created_ts,starter,category,approved_by,approved_ts,review_due) "
                              "VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?,?)", (n, d, ip, bo, tp, g, "Approved", "system", now(), cat, "system", now(), due))  # not starter: existing starter count stays
    from . import tenancy as ten
    # Shared templates (no customer) are visible to every tenant; a customer's own templates only to that customer.
    ten.EXTRA_TABLE_RULES["change_models"] = "(org_id IS NULL OR in_scope(org_id))"
    ten._tables.clear()

EXAMPLE_TEMPLATES = [
    ("Restart Non-Critical Service", "Service",
     "Restart one non-critical application or system service during business hours, with no dependency on production traffic.",
     "1. Confirm the service is non-critical and no users are mid-transaction.\n2. Restart the service.\n3. Check the service state and its log for errors.",
     "Start the service again; if it fails, restore the previous configuration or package and start it.",
     "Service reports running; dependent health check passes; no new errors in the service log for 15 minutes.", "Server"),
    ("Add Read-Only Monitoring Check", "Monitoring",
     "Add a read-only availability or performance check (ping, HTTP status, certificate expiry) for a device or service.",
     "1. Define the check target, interval and alert threshold.\n2. Add the check in the monitoring configuration.\n3. Run the check once.",
     "Remove the new check from the monitoring configuration.",
     "The check runs and reports the expected state; no configuration on the monitored device changed.", "Server"),
    ("Update Switch Port Description", "Network",
     "Change the text description of one access switch port. No VLAN, trunk or uplink changes.",
     "1. Back up the switch configuration.\n2. Set the new port description.\n3. Save the configuration.",
     "Set the previous description from the backup and save.",
     "The port shows the new description; port state, VLAN and uplinks are unchanged in the configuration diff.", "Network"),
]

def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")

def is_staff(u):
    return not _nav.is_customer_only(u)

# ---------------- workflow progress bars ----------------
TICKET_STAGES = ["New", "Assigned", "In Progress", "Waiting", "Resolved", "Closed"]
CHANGE_STAGES = ["New", "Assess", "Authorize", "Scheduled", "Implement", "Review", "Closed"]

def _bar(stages, idx, stopped=None):
    out = []
    for i, s in enumerate(stages):
        state = "done" if (stopped or i < idx) else "current" if i == idx else "todo"
        if stopped and i == idx: state = "done"
        out.append({"label": s, "state": state})
    return {"steps": out, "stopped": stopped, "current": stopped or stages[idx]}

def ticket_flow(t):
    st = (t or {}).get("status") or "New"
    if st == "New": idx = 1 if (t.get("assignee") or "").strip() else 0
    elif st in TICKET_STAGES: idx = TICKET_STAGES.index(st)
    elif st == "Cancelled": return _bar(TICKET_STAGES, 0, "Cancelled")
    else: idx = 0
    return _bar(TICKET_STAGES, idx)

def change_flow(c):
    c = c or {}; st = c.get("status") or "Draft"
    if st in ("Rejected", "Cancelled"):
        # show how far it got: rejected during authorization, cancelled wherever it stopped
        idx = 2 if st == "Rejected" else (4 if c.get("actual_start") else 2 if c.get("submitted_ts") else 0)
        return _bar(CHANGE_STAGES, idx, st)
    if st == "Draft":
        assessed = c.get("risk_score") is not None or ((c.get("impl_plan") or "").strip() and (c.get("backout") or "").strip())
        idx = 1 if assessed else 0
    elif st == "Pending Approval": idx = 2
    elif st == "Approved": idx = 3          # authorized; next is scheduling / implementation
    elif st == "Scheduled": idx = 3
    elif st == "In Progress": idx = 4
    elif st in ("Completed", "Failed - Backed Out"):
        idx = 5 if c.get("pir_status") == "Required" else 6
    else: idx = 0
    bar = _bar(CHANGE_STAGES, idx)
    if st in ("Completed", "Failed - Backed Out") and idx == 6:
        for s in bar["steps"]: s["state"] = "done"
    if st == "Failed - Backed Out": bar["note"] = "Failed - Backed Out"
    return bar

# ---------------- linked items ----------------
def ticket_links(t):
    tid = t["id"]
    from . import problems
    try: prbs = problems.problems_for("ticket", tid)
    except Exception: prbs = []
    assets = q("SELECT id, name FROM assets WHERE id=?", (t.get("asset_id") or 0,)) if t.get("asset_id") else []
    chg = q("SELECT c.id, c.title, c.status, c.change_key FROM ticket_changes x JOIN changes c ON c.id=x.change_id WHERE x.ticket_id=? ORDER BY c.id", (tid,))
    return {"problems": prbs, "assets": assets, "changes": chg}

def change_links(c):
    cid = c["id"]
    from . import problems
    try: prbs = problems.problems_for("change", cid)
    except Exception: prbs = []
    tks = q("SELECT t.id, t.title, t.status, t.ticket_key, t.ticket_type FROM ticket_changes x JOIN tickets t ON t.id=x.ticket_id WHERE x.change_id=? ORDER BY t.id", (cid,))
    items = q("SELECT i.kind, i.ref_id, COALESCE(a.name, i.label) name FROM change_items i LEFT JOIN assets a ON a.id=i.ref_id AND i.kind='asset' WHERE i.change_id=? ORDER BY i.kind, lower(COALESCE(a.name, i.label))", (cid,))
    return {"problems": prbs, "tickets": tks, "items": items}

# ---------------- change notes (work notes vs customer comments) ----------------
def change_notes_for(cid, staff=True):
    return (
        q("SELECT * FROM change_notes WHERE change_id=? ORDER BY id DESC", (cid,))
        if staff else
        q("SELECT * FROM change_notes WHERE change_id=? AND visibility='customer' ORDER BY id DESC", (cid,))
    )

# ---------------- CI conflict detection ----------------
LIVE = ("Cancelled", "Rejected", "Completed", "Failed - Backed Out")
def _items(cid):
    s = {(x["kind"], x["ref_id"]) for x in q("SELECT kind, ref_id FROM change_items WHERE change_id=?", (cid,)) if x["kind"] == "asset" or x["ref_id"]}
    return s

def conflicts_map(changes):
    """{change_id: [plain-English conflict, ...]} for the given changes. Changes are only compared inside the same customer
    (org_id), so one customer's changes never show up as conflicts for another. Rows must already be tenant-scoped."""
    out = {}
    live = [c for c in changes if c.get("start") and c.get("end") and c["status"] not in LIVE]
    items = {c["id"]: _items(c["id"]) for c in live}
    frz = q("SELECT * FROM change_freeze")
    for c in live:
        msgs = []
        for o in live:
            if o["id"] == c["id"] or o.get("org_id") != c.get("org_id"): continue
            if o["start"] < c["end"] and o["end"] > c["start"]:
                shared = items[c["id"]] & items[o["id"]]
                if shared:
                    msgs.append(f"Overlaps {o.get('change_key') or '#' + str(o['id'])} ({o['start']} to {o['end']}) on {len(shared)} shared device / CI{'s' if len(shared) != 1 else ''}")
        if c.get("change_type") != "Emergency":
            for f in frz:
                if f["start"] < c["end"] and f["end"] > c["start"]:
                    msgs.append(f"Falls inside change freeze '{f['name']}' ({f['start']} to {f['end']})")
        if msgs: out[c["id"]] = msgs
    return out

def change_conflicts(c):
    if not c or not c.get("start") or not c.get("end"): return []
    rows = q("SELECT * FROM changes WHERE start IS NOT NULL AND end IS NOT NULL AND start < ? AND end > ?", (c["end"], c["start"]))
    if not any(r["id"] == c["id"] for r in rows): rows.append(dict(c))
    return conflicts_map(rows).get(c["id"], [])

# ---------------- my group's unassigned queue ----------------
def my_groups(u):
    return sorted(g for g in (u.get("group_list") or []) if g)

def group_unassigned_sql(u):
    gs = my_groups(u)
    if not gs: return " AND 0", []
    return (" AND status NOT IN ('Resolved','Closed') AND COALESCE(assignee,'')='' AND group_name IN (" + ",".join("?" * len(gs)) + ")", gs)

def group_unassigned_count(u):
    if not is_staff(u): return 0
    gs = my_groups(u)
    if not gs: return 0
    return (q("SELECT COUNT(*) n FROM tickets WHERE status NOT IN ('Resolved','Closed') AND COALESCE(assignee,'')='' AND group_name IN (SELECT value FROM json_each(?))", (json.dumps(gs),), one=True) or {"n": 0})["n"]

@router.post("/tickets/{tid}/claim")
def ticket_claim(tid: int, u=Depends(user), back: str = Form("")):
    _staff(u)
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin") and t.get("org_id") is not None:
        from . import tenancy as ten
        ten.require_org_access(u, t["org_id"], write=True)
    dest = back if back.startswith("/tickets") else f"/tickets/{tid}"
    if (t.get("group_name") or "") not in my_groups(u) and not u.get("is_admin"):
        return go(dest, "That ticket is assigned to a group you are not in")
    if (t.get("assignee") or "").strip():
        return go(dest, f"Already assigned to {t['assignee']}")
    if t["status"] in ("Resolved", "Closed"):
        return go(dest, "That ticket is already resolved or closed")
    ex("UPDATE tickets SET assignee=?, updated_by=? WHERE id=? AND COALESCE(assignee,'')=''", (u["username"], u["username"], tid))
    ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], f"claimed by {u['username']}", "system", "internal"))
    audit(u, f"ticket {tid} claimed by {u['username']}")
    return go(dest, "Assigned to you")

JINJA = {"wf_ticket": ticket_flow, "wf_change": change_flow, "polish_ticket_links": ticket_links, "polish_change_links": change_links,
         "polish_change_notes": change_notes_for, "polish_change_conflicts": change_conflicts, "polish_group_unassigned": group_unassigned_count,
         "polish_my_groups": my_groups}
