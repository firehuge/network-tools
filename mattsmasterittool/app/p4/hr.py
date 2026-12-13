"""Confidential HR cases (/hr). ISO/IEC 20000-1:2018 clause 8.7.3 (information security) and 8.6.2 (service requests); ITIL Version 5.
Design: HR cases live ONLY in their own tables (hr_cases, hr_notes, hr_activity), never in tickets, so no ticket list, search, report,
export, API, webhook, approval inbox or customer portal can reach them by construction. Subject, details, separation reason, notes
and activity text are encrypted at rest with MMIT's Fernet app key (cloud.enc); the audit log holds case numbers and actions only.
Visibility: exactly the requester (own cases; requester-visible updates only, never internal HR notes) and members of the HR group.
Everyone else - including global administrators who are not in HR - gets 404 on /hr/{id}. The HR queue is HR-only.
Send to IT: Onboarding / Offboarding cases (and a person's profile) spawn one Service Request (REQ) that lists only work details,
team / customer assignments and assigned stockroom hardware; HR notes, case details and any separation reason never leave HR."""
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from .. import nav as _nav
from ..main_p2 import go
from . import pii_guard

router = APIRouter()
CATEGORIES = ["General HR question", "Offboarding", "Onboarding", "Other", "Role / team change", "Workplace and equipment"]   # alphabetical; no pay / medical categories
STATUSES = ["Closed", "In review", "New", "Resolved", "Waiting on requester"]
OPEN = ("New", "In review", "Waiting on requester")
IT_KINDS = ("Offboarding", "Onboarding")

SCHEMA = """
CREATE TABLE IF NOT EXISTS hr_cases(id INTEGER PRIMARY KEY, case_no TEXT UNIQUE, requester TEXT NOT NULL, subject_person_id INTEGER, category TEXT, status TEXT DEFAULT 'New',
  title_enc TEXT, body_enc TEXT, reason_enc TEXT, assigned_hr TEXT, effective_date TEXT, it_ticket_id INTEGER, it_ticket_ts TEXT, created TEXT, updated TEXT, closed_ts TEXT);
CREATE TABLE IF NOT EXISTS hr_notes(id INTEGER PRIMARY KEY, case_id INTEGER, author TEXT, ts TEXT, note_enc TEXT, visibility TEXT DEFAULT 'internal');
CREATE TABLE IF NOT EXISTS hr_activity(id INTEGER PRIMARY KEY, case_id INTEGER, ts TEXT, who TEXT, action_enc TEXT);
"""

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        for t in ("hr_activity", "hr_notes"):
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_upd BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_del BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")

# ---------- crypto ----------
def enc(text):
    from ..cloud import enc as _e
    return _e({"t": text or ""})
def dec(s):
    if not s: return ""
    try:
        from ..cloud import dec as _d
        return _d(s).get("t", "")
    except Exception: return "(unreadable: encryption key changed)"

# ---------- strict access (never uses is_admin / is_platform_admin) ----------
def is_hr(u): return bool(u) and "HR" in (u.get("group_list") or []) and not u.get("preview_role")
def require_hr(u):
    if not is_hr(u): raise HTTPException(404, "Not found")
def can_view(u, c): return bool(c) and (c["requester"] == u["username"] or is_hr(u))
def staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "HR requests are for staff accounts.")
def get_case(u, cid):
    """The ONE access check for every case handler: requester or HR, everything else 404 (never confirms the case exists)."""
    c = q("SELECT * FROM hr_cases WHERE id=?", (cid,), one=True)
    if not c or not can_view(u, c): raise HTTPException(404, "Not found")
    return c
def ticket_ref(tid):
    """IT ticket created by Send to IT (internal, org NULL): read unscoped so HR sees its key / status (never IT notes)."""
    if not tid: return None
    from . import tenancy as ten
    r = ten.q_raw("SELECT id, ticket_key, status FROM tickets WHERE id=?", (tid,))
    return r[0] if r else None
def can_send_person(u): return is_hr(u) or bool(u.get("is_platform_admin"))

def act(cid, who, text): ex("INSERT INTO hr_activity(case_id, ts, who, action_enc) VALUES(?,?,?,?)", (cid, now(), who, enc(text[:500])))
def _view(c):
    d = dict(c); d["title"] = dec(c["title_enc"]); d["body"] = dec(c["body_enc"]); d["reason"] = dec(c.get("reason_enc")); return d
def hr_members():
    from ..db import canon_groups
    return [r["username"] for r in q("SELECT username, groups FROM users ORDER BY lower(username)") if "HR" in canon_groups(r["groups"])]

def open_count(): return (q("SELECT COUNT(*) n FROM hr_cases WHERE status IN ('New','In review','Waiting on requester')", one=True) or {}).get("n", 0)

# ---------- Send to IT ----------
def it_request(p, kind, effective=None):
    """-> (title, description) for the IT Service Request. Built ONLY from work-directory fields, team / customer assignments and
    assigned hardware. It never reads hr_cases / hr_notes content."""
    from . import people as P
    mgr = q("SELECT full_name FROM people WHERE id=?", (p["manager_id"],), one=True) if p.get("manager_id") else None
    when = effective or (p.get("start_date") if kind == "Onboarding" else p.get("end_date")) or "TBD"
    title = (f"Onboarding: Set up accounts & workstation for {p['full_name']} (starts {when})" if kind == "Onboarding"
             else f"Offboarding: Disable accounts, revoke access & recover hardware for {p['full_name']} (last day {when})")
    L = [f"{kind} request from HR (work details only).", "", f"Person: {p['full_name']}", f"Title: {p.get('title') or '-'}", f"Department: {p.get('department') or '-'}",
         f"Manager: {(mgr or {}).get('full_name') or '-'}", f"Location / timezone: {p.get('location') or '-'} / {p.get('timezone') or '-'}",
         f"Work email: {p.get('work_email') or '-'}", f"MMIT login: {p.get('username') or '-'}", f"{'Start date' if kind == 'Onboarding' else 'Last day'}: {when}"]
    from . import tenancy as ten
    with ten.as_org_scope(None):   # HR / global admin action: the whole assignment picture so IT can act on it
        ts = P.teams_of(p["id"]); cs = P.customers_of(p["id"]); hw = P.hardware(p)
    L += ["", "Teams: " + (", ".join(t["name"] for t in ts) or "-"), "Customer assignments: " + (", ".join(c["name"] for c in cs) or "-")]
    if kind == "Onboarding":
        L += ["", "Checklist:", "[ ] Create directory / email accounts", "[ ] Add to groups for: " + (", ".join(t["name"] for t in ts) or "their team"),
              "[ ] VPN, MFA token and application access", "[ ] Laptop / phone / peripherals (issue from the hardware stockroom)", "[ ] MMIT login and customer access (via suggestions)", "[ ] On-call enrolment if applicable"]
    else:
        L += ["", "Checklist:", "[ ] Disable directory / email / VPN accounts on the last day", "[ ] Revoke certificates, tokens and privileged access", "[ ] Remove from groups, on-call and approver lists",
              "[ ] Reassign open tickets and project tasks", "[ ] Recover assigned hardware listed below, then wipe per NIST SP 800-88", "[ ] Mailbox / data handoff to the manager"]
    L += ["", "Assigned hardware (from the stockroom):"] + ([f"- {a['name']} {a.get('model') or ''} serial {a.get('serial') or '-'} tag {a.get('asset_tag') or '-'}".replace("  ", " ") for a in hw] or ["- none recorded"])
    return title, "\n".join(L)

def spawn_it(u, p, kind, effective=None):
    """Create (or link to the existing) REQ for this person + kind. Idempotent through people.it_*_ticket_id."""
    col = "it_onboard_ticket_id" if kind == "Onboarding" else "it_offboard_ticket_id"
    cur = q(f"SELECT {col} t FROM people WHERE id=?", (p["id"],), one=True)
    if cur and cur["t"] and ticket_ref(cur["t"]): return cur["t"], False
    from ..main import SLA_HOURS
    title, desc = it_request(p, kind, effective)
    created = dt.datetime.now().replace(microsecond=0)
    # Service Request (REQ key from the ITSM insert trigger), Help Desk queue, internal (no customer org). Only work details travel.
    tid = ex("INSERT INTO tickets(title, description, requester, group_name, priority, status, created, due, org_id, ticket_type, source, updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (title[:150], desc, u["username"], "Help Desk", "P3", "New", str(created), str(created + dt.timedelta(hours=SLA_HOURS.get("P3", 72))), None, "Service Request", "hr", u["username"]))
    ex(f"UPDATE people SET {col}=? WHERE id=?", (tid, p["id"]))
    if kind == "Offboarding" and p.get("status") not in ("Offboarding", "Offboarded"): ex("UPDATE people SET status='Offboarding' WHERE id=?", (p["id"],))
    if kind == "Onboarding" and p.get("status") == "Active" and (p.get("start_date") or "") > dt.date.today().isoformat(): ex("UPDATE people SET status='Onboarding' WHERE id=?", (p["id"],))
    return tid, True

# ---------- pages ----------
@router.get("/hr", response_class=HTMLResponse)
def hr_home(request: Request, view: str = "mine", status: str = "", category: str = "", msg: str = "", u=Depends(user)):
    staff(u); hr = is_hr(u)
    mine = [_view(c) for c in q("SELECT * FROM hr_cases WHERE requester=? ORDER BY id DESC", (u["username"],))]
    queue = []
    if hr and view == "queue":
        sql, args = "SELECT * FROM hr_cases WHERE 1=1", []
        if status in STATUSES: sql += " AND status=?"; args.append(status)
        else: sql += " AND status IN ('New','In review','Waiting on requester')"
        if category in CATEGORIES: sql += " AND category=?"; args.append(category)
        queue = [_view(c) for c in q(sql + " ORDER BY id DESC", tuple(args))]
    kpi = {s: (q("SELECT COUNT(*) n FROM hr_cases WHERE status=?", (s,), one=True) or {}).get("n", 0) for s in OPEN} if hr else {}
    return render(request, "hr_list.html", u, mine=mine, queue=queue, hr=hr, view="queue" if hr and view == "queue" else "mine", kpi=kpi, statuses=STATUSES, categories=CATEGORIES, status=status, category=category, msg=msg)

@router.get("/hr/new", response_class=HTMLResponse)
def hr_new_form(request: Request, category: str = "", person_id: int = 0, msg: str = "", u=Depends(user)):
    staff(u)
    return render(request, "hr_new.html", u, categories=CATEGORIES, category=category if category in CATEGORIES else "General HR question", person_id=person_id, msg=msg,
                  people=q("SELECT id, full_name, department FROM people WHERE status<>'Offboarded' ORDER BY lower(full_name)"))

@router.post("/hr/new")
def hr_new(u=Depends(user), category: str = Form(...), title: str = Form(...), body: str = Form(""), subject_person_id: str = Form(""), effective_date: str = Form(""), reason: str = Form("")):
    staff(u)
    pii_guard.reject("HR case", title, body, reason, who=u["username"])
    if category not in CATEGORIES: raise HTTPException(400, "Pick a category")
    if not title.strip(): raise HTTPException(400, "A short subject is required")
    eff = None
    if effective_date.strip():
        try: eff = dt.date.fromisoformat(effective_date.strip()[:10]).isoformat()
        except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")
    sp = int(subject_person_id) if subject_person_id.isdigit() and q("SELECT 1 FROM people WHERE id=?", (int(subject_person_id),), one=True) else None
    yr = dt.date.today().year
    n = (q("SELECT COUNT(*) n FROM hr_cases WHERE case_no LIKE ?", (f"HR-{yr}-%",), one=True) or {}).get("n", 0) + 1
    while q("SELECT 1 FROM hr_cases WHERE case_no=?", (f"HR-{yr}-{n:04d}",), one=True): n += 1
    no = f"HR-{yr}-{n:04d}"
    cid = ex("INSERT INTO hr_cases(case_no, requester, subject_person_id, category, status, title_enc, body_enc, reason_enc, effective_date, created, updated) VALUES(?,?,?,?,'New',?,?,?,?,?,?)",
             (no, u["username"], sp, category, enc(title.strip()[:200]), enc(body.strip()[:20000]), enc(reason.strip()[:2000]) if category == "Offboarding" and reason.strip() else None, eff, now(), now()))
    act(cid, u["username"], "Case submitted"); audit(u, f"hr: {no} submitted")
    return go(f"/hr/{cid}", f"{no} submitted. Only you and HR can see it.")

@router.get("/hr/{cid:int}", response_class=HTMLResponse)
def hr_case(request: Request, cid: int, msg: str = "", u=Depends(user)):
    staff(u); c = get_case(u, cid); hr = is_hr(u); v = _view(c)
    notes = q("SELECT * FROM hr_notes WHERE case_id=? ORDER BY id", (cid,))
    notes = [dict(n, text=dec(n["note_enc"])) for n in notes if hr or n["visibility"] == "requester"]
    acts = [dict(a, text=dec(a["action_enc"])) for a in q("SELECT * FROM hr_activity WHERE case_id=? ORDER BY id", (cid,))] if hr else []
    p = q("SELECT * FROM people WHERE id=?", (c["subject_person_id"],), one=True) if c["subject_person_id"] else None
    preview = it_request(p, c["category"], c["effective_date"]) if hr and p and c["category"] in IT_KINDS else None
    it = ticket_ref(c["it_ticket_id"]) if hr else None
    return render(request, "hr_case.html", u, c=v, notes=notes, acts=acts, hr=hr, p=p, preview=preview, it=it, statuses=STATUSES, members=hr_members() if hr else [], msg=msg)

@router.post("/hr/{cid:int}/reply")
def hr_reply(cid: int, u=Depends(user), note: str = Form(...), visibility: str = Form("requester")):
    staff(u); c = get_case(u, cid)
    pii_guard.reject("HR case", note, who=u["username"])
    if not note.strip(): return go(f"/hr/{cid}", "Write a message first")
    vis = visibility if is_hr(u) and visibility in ("internal", "requester") else "requester"
    ex("INSERT INTO hr_notes(case_id, author, ts, note_enc, visibility) VALUES(?,?,?,?,?)", (cid, u["username"], now(), enc(note.strip()[:20000]), vis))
    upd = "UPDATE hr_cases SET updated=?" + (", status='In review'" if not is_hr(u) and c["status"] == "Waiting on requester" else "") + " WHERE id=?"
    ex(upd, (now(), cid)); act(cid, u["username"], "Internal HR note added" if vis == "internal" else "Reply added")
    audit(u, f"hr: {c['case_no']} {'internal note' if vis == 'internal' else 'reply'}"); return go(f"/hr/{cid}", "Note saved" if vis == "internal" else "Reply sent")

@router.post("/hr/{cid:int}/update")
def hr_update(cid: int, u=Depends(user), status: str = Form(...), assigned_hr: str = Form("")):
    staff(u); c = get_case(u, cid); require_hr(u)
    if status not in STATUSES: raise HTTPException(400, "Unknown status")
    if assigned_hr and assigned_hr not in hr_members(): raise HTTPException(400, "Cases can be assigned only to HR members")
    ex("UPDATE hr_cases SET status=?, assigned_hr=?, updated=?, closed_ts=? WHERE id=?", (status, assigned_hr or None, now(), now() if status in ("Resolved", "Closed") else None, cid))
    if status != c["status"]: ex("INSERT INTO hr_notes(case_id, author, ts, note_enc, visibility) VALUES(?,?,?,?,'requester')", (cid, u["username"], now(), enc(f"Status changed to {status}")))
    act(cid, u["username"], f"Status {c['status']} -> {status}; assigned {assigned_hr or '-'}"); audit(u, f"hr: {c['case_no']} updated")
    return go(f"/hr/{cid}", "Updated")

@router.post("/hr/{cid:int}/send-to-it")
def hr_send_it(cid: int, u=Depends(user)):
    staff(u); c = get_case(u, cid); require_hr(u)
    if c["category"] not in IT_KINDS: raise HTTPException(400, "Send to IT is for Onboarding and Offboarding cases")
    p = q("SELECT * FROM people WHERE id=?", (c["subject_person_id"],), one=True) if c["subject_person_id"] else None
    if not p: return go(f"/hr/{cid}", "Link the case to a person in the directory first")
    if ticket_ref(c["it_ticket_id"]): return go(f"/hr/{cid}", "Already sent to IT")
    tid, new = spawn_it(u, p, c["category"], c["effective_date"])
    ex("UPDATE hr_cases SET it_ticket_id=?, it_ticket_ts=?, updated=? WHERE id=?", (tid, now(), now(), cid))
    k = (ticket_ref(tid) or {}).get("ticket_key") or f"#{tid}"
    act(cid, u["username"], f"Sent to IT as {k}"); audit(u, f"hr: {c['case_no']} sent to IT as {k}")
    return go(f"/hr/{cid}", f"Sent to IT as {k} (work details only; HR notes and reasons stay in HR)")

@router.post("/people/{pid:int}/send-to-it")
def person_send_it(pid: int, u=Depends(user), kind: str = Form(...), effective_date: str = Form("")):
    staff(u)
    if not can_send_person(u): raise HTTPException(403, "Only HR or a global administrator can send onboarding / offboarding to IT")
    if kind not in IT_KINDS: raise HTTPException(400, "Choose Onboarding or Offboarding")
    p = q("SELECT * FROM people WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "Person not found")
    eff = effective_date.strip()[:10] or None
    tid, new = spawn_it(u, p, kind, eff)
    k = (ticket_ref(tid) or {}).get("ticket_key") or f"#{tid}"
    audit(u, f"people: {kind.lower()} for person #{pid} sent to IT as {k}")
    return go(f"/people/{pid}", f"{kind} sent to IT as {k}" if new else f"Already sent to IT as {k}")

JINJA = {"hr_is_member": is_hr}
