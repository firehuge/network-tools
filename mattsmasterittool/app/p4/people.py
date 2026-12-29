"""People & Org Directory ("Workday-lite"). ISO/IEC 20000-1:2018 clauses 5.3 (roles), 7.2 (competence) and 8.6.2 (onboarding requests);
ITIL Version 5 workforce & talent management (work information only).
* Work-only phone book: name, work email / phone, title, department, manager (cycle-safe), location / timezone, status, optional MMIT
  login, start / end dates. HARD RULE: no SSN, date of birth, home address, personal medical / banking or pay fields exist anywhere,
  and pii_guard rejects SSN- or card-shaped input on every directory form.
* Offline org chart (/people/org-chart) built from manager links.
* Teams (ticket queues, monitoring owner teams, on-call groups) and customer memberships feed pickers; role / customer access changes
  are SUGGESTIONS only (people_sync_queue) that a global admin applies one at a time; nothing elevates a login automatically.
* Assigned stockroom hardware (assets.lifecycle_state='Assigned') on each profile; 1-click Send to IT onboarding / offboarding REQ.
Tenancy: org_id NULL = internal directory (every staff account); org-owned rows follow in_scope(org_id). Customers get 403."""
import datetime as dt, csv, io, json
from fastapi import APIRouter, Request, Depends, HTTPException, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from ..db import q, ex, now, conn
from ..main import user, render, audit
from .. import nav as _nav
from ..main_p2 import go
from . import pii_guard

router = APIRouter()
STATUSES = ["Active", "Offboarded", "Offboarding", "On Leave", "Onboarding"]   # alphabetical
TYPES = ["Contractor", "Employee", "Vendor"]
TEAM_KINDS = ["Customer team", "Function", "Team"]
MEMBER_ROLES = ["Backup", "Lead", "Member"]
SEED_TEAMS = [("Finance", "Finance"), ("Help Desk", "Help Desk"), ("ISSO", "ISSO"), ("Network", "Network"), ("PM", "PM"), ("Server", "Server")]
FIELDS = ["full_name", "title", "department", "work_email", "work_phone", "location", "timezone", "employee_ref"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, org_id INTEGER, username TEXT, employee_ref TEXT, full_name TEXT NOT NULL, title TEXT, department TEXT,
  work_email TEXT, work_phone TEXT, location TEXT, timezone TEXT, manager_id INTEGER, status TEXT DEFAULT 'Active', person_type TEXT DEFAULT 'Employee',
  start_date TEXT, end_date TEXT, it_onboard_ticket_id INTEGER, it_offboard_ticket_id INTEGER, updated_by TEXT, updated_ts TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, kind TEXT DEFAULT 'Team', description TEXT, role_group TEXT,
  queue_name TEXT, lead_person_id INTEGER, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS team_members(team_id INTEGER, person_id INTEGER, member_role TEXT DEFAULT 'Member', ts TEXT, PRIMARY KEY(team_id, person_id));
CREATE TABLE IF NOT EXISTS people_customers(person_id INTEGER, org_id INTEGER, role_hint TEXT DEFAULT 'operator', ts TEXT, PRIMARY KEY(person_id, org_id));
CREATE TABLE IF NOT EXISTS people_sync_queue(id INTEGER PRIMARY KEY, kind TEXT, person_id INTEGER, username TEXT, value TEXT, detail TEXT, status TEXT DEFAULT 'Pending', who TEXT, ts TEXT, done_by TEXT, done_ts TEXT);
"""

def _team_sql(c, operation, table, col, args):
    """Run a reference query using identifiers discovered from database metadata."""
    import re
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", col):
        raise RuntimeError("Unsupported team reference identifier; duplicate teams were not changed")
    from string import Template
    templates = {
        "count": 'SELECT COUNT(*) FROM "$table" WHERE "$col"=?',
        "move": 'UPDATE "$table" SET "$col"=? WHERE "$col"=?',
    }
    return c.execute(Template(templates[operation]).substitute(table=table, col=col), args)


def _team_references(c):
    """Find every scalar team identifier, including additional columns and declared foreign keys."""
    from .. import db
    refs = {("team_members", "team_id")}
    if db._backend_engine() == "postgresql":
        tables = {r[0] for r in c.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'").fetchall()}
        for t, col, typ in c.execute(
            "SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_schema=current_schema()").fetchall():
            _add_team_column(refs, t, col)
        for t, col in c.execute(
            "SELECT tc.table_name, kcu.column_name FROM information_schema.table_constraints tc "
            "JOIN information_schema.key_column_usage kcu ON tc.constraint_name=kcu.constraint_name AND tc.table_schema=kcu.table_schema "
            "JOIN information_schema.constraint_column_usage ccu ON tc.constraint_name=ccu.constraint_name AND tc.table_schema=ccu.table_schema "
            "WHERE tc.constraint_type='FOREIGN KEY' AND tc.table_schema=current_schema() AND ccu.table_name='teams'").fetchall():
            refs.add((t, col))
    else:
        rows = c.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        tables = {r[0] for r in rows}
        for t, sql in rows:
            if "team" not in (sql or "").lower(): continue
            for col in c.execute("SELECT name, type FROM pragma_table_info(?)", (t,)).fetchall():
                _add_team_column(refs, t, col[0])
            for fk in c.execute("SELECT \"table\", \"from\" FROM pragma_foreign_key_list(?)", (t,)).fetchall():
                if fk[0] == "teams": refs.add((t, fk[1]))
    refs = {(t, col) for t, col in refs if t in tables and t not in ("audit", "audit_anchors")}
    return sorted(refs), tables


def _add_team_column(refs, table, col):
    name = col.lower()
    if name == "team_id" or name.endswith("_team_id"):
        refs.add((table, col))


def _single_org(c):
    orgs = c.execute("SELECT id FROM orgs").fetchall()
    return orgs[0][0] if len(orgs) == 1 else None


def _team_default(n, g):
    return {"name": n, "kind": "Function", "role_group": g, "queue_name": g,
            "description": f"{n} ticket queue, monitoring owner team and on-call group",
            "lead_person_id": None, "active": 1}


def _saved_team_views(c, tables):
    if "saved_views" not in tables: return []
    return [dict(r) for r in c.execute("SELECT id, query FROM saved_views WHERE page=?", ("/people",)).fetchall()]


def _view_team_ids(query):
    from urllib.parse import parse_qsl
    return {int(v) for k, v in parse_qsl(query or "", keep_blank_values=True) if k == "team" and v.isdigit()}


def _cleanup_duplicate_teams(c):
    """Merge default-team duplicates only on a single-organization install. Preserve every customized team."""
    oid = _single_org(c)
    if oid is None: return
    groups = []
    for n, g in SEED_TEAMS:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM teams WHERE name=? AND (org_id=? OR org_id IS NULL) ORDER BY id", (n, oid)).fetchall()]
        if len(rows) > 1: groups.append((n, g, rows))
    if not groups: return

    # Serialize with adoption and user edits, then re-read before moving anything.
    c.execute("UPDATE teams SET id=id WHERE id=?", (groups[0][2][0]["id"],))
    if _single_org(c) != oid: return

    from .. import auditrec
    refs, tables = _team_references(c)
    manual = {r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'people: team #% created'").fetchall()}
    changes = []
    for n, g, _ in groups:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM teams WHERE name=? AND (org_id=? OR org_id IS NULL) ORDER BY id", (n, oid)).fetchall()]
        if len(rows) < 2: continue
        expected = _team_default(n, g)

        def customized(t):
            if any(t.get(k) != v for k, v in expected.items()): return True
            return f"people: team #{t['id']} created" in manual

        views = _saved_team_views(c, tables)

        def ref_count(t):
            tid = t["id"]
            count = 0
            for table, col in refs:
                count += _team_sql(c, "count", table, col, (tid,)).fetchone()[0]
            count += sum(1 for v in views if tid in _view_team_ids(v["query"]))
            return count

        counts = {t["id"]: ref_count(t) for t in rows}
        keep = min(rows, key=lambda t: (not customized(t), counts[t["id"]] == 0, -counts[t["id"]],
                                       t["org_id"] != oid, t["id"]))
        removed = [t for t in rows if t["id"] != keep["id"] and not customized(t)]
        if not removed: continue
        kept_id = keep["id"]
        for dup in removed:
            old = dup["id"]
            moved = {}
            overlaps = []
            for m in [dict(r) for r in c.execute("SELECT * FROM team_members WHERE team_id=?", (old,)).fetchall()]:
                existing = c.execute("SELECT * FROM team_members WHERE team_id=? AND person_id=?",
                                     (kept_id, m["person_id"])).fetchone() if m["person_id"] is not None else c.execute(
                                         "SELECT * FROM team_members WHERE team_id=? AND person_id IS NULL", (kept_id,)).fetchone()
                if existing:
                    existing = dict(existing)
                    overlaps.append(m)
                    if m["person_id"] is None:
                        c.execute("DELETE FROM team_members WHERE team_id=? AND person_id IS NULL", (old,))
                    else:
                        rank = {"Member": 0, "Backup": 1, "Lead": 2}
                        if rank.get(m["member_role"], -1) > rank.get(existing["member_role"], -1):
                            c.execute("UPDATE team_members SET member_role=? WHERE team_id=? AND person_id=?",
                                      (m["member_role"], kept_id, m["person_id"]))
                        c.execute("DELETE FROM team_members WHERE team_id=? AND person_id=?", (old, m["person_id"]))
            for table, col in refs:
                cur = _team_sql(c, "move", table, col, (kept_id, old))
                if cur.rowcount and cur.rowcount > 0:
                    moved[table + "." + col] = cur.rowcount
            from urllib.parse import parse_qsl, urlencode
            for v in _saved_team_views(c, tables):
                if old in _view_team_ids(v["query"]):
                    pairs = parse_qsl(v["query"] or "", keep_blank_values=True)
                    pairs = [(k, str(kept_id) if k == "team" and val.isdigit() and int(val) == old else val) for k, val in pairs]
                    c.execute("UPDATE saved_views SET query=? WHERE id=?", (urlencode(pairs), v["id"]))
                    moved["saved_views.query"] = moved.get("saved_views.query", 0) + 1
            c.execute("DELETE FROM teams WHERE id=?", (old,))
            entry = {"removed": dup, "kept_id": kept_id, "moved": moved}
            if overlaps: entry["overlapping_memberships"] = overlaps
            changes.append(entry)

        # Preserve visibility when the customized or referenced survivor had not yet been adopted.
        if keep["org_id"] is None and any(t["org_id"] == oid for t in removed):
            other = c.execute("SELECT id FROM teams WHERE name=? AND org_id=?", (n, oid)).fetchone()
            if not other:
                c.execute("UPDATE teams SET org_id=? WHERE id=?", (oid, kept_id))
                changes[-1]["kept_org_id"] = oid

    if changes:
        action = f"people: default team cleanup removed {len(changes)} duplicate teams; " + json.dumps(changes, sort_keys=True, separators=(",", ":"), default=str)
        et, oc, _ = auditrec.classify(action, "system")
        c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip,session_hash,target) VALUES(?,?,?,?,?,?,?,?)",
                  (now(), "system", action, et, oc, "", "", "teams"))


def _team_exists_for_seed(c, name):
    if c.execute("SELECT id FROM teams WHERE name=? AND org_id IS NULL", (name,)).fetchone(): return True
    st = c.execute("SELECT v FROM settings WHERE k=?", ("default_org_id",)).fetchone()
    if not st or not str(st[0] or "").isdigit(): return False
    did = int(st[0])
    if _single_org(c) != did: return False
    return bool(c.execute("SELECT id FROM teams WHERE name=? AND org_id=?", (name, did)).fetchone())


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(people)")}
        for col, typ in (("it_onboard_ticket_id", "INTEGER"), ("it_offboard_ticket_id", "INTEGER"), ("person_type", "TEXT DEFAULT 'Employee'")):
            if col not in cols: c.execute(f"ALTER TABLE people ADD COLUMN {col} {typ}")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_people_username ON people(username) WHERE username IS NOT NULL")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_teams_org_name ON teams(IFNULL(org_id,0), name)")
    with conn() as c:
        _cleanup_duplicate_teams(c)
        for n, g in SEED_TEAMS:
            if _team_exists_for_seed(c, n): continue
            d = _team_default(n, g)
            c.execute("INSERT INTO teams(org_id, name, kind, role_group, queue_name, description) VALUES(NULL,?,?,?,?,?) ON CONFLICT DO NOTHING",
                      (n, d["kind"], d["role_group"], d["queue_name"], d["description"]))

# ---------- access ----------
def staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "The people directory is for IT staff.")
def is_hr(u):
    """Strict HR membership (ignores global admin): used for HR-only fields and the HR queue."""
    return "HR" in (u.get("group_list") or []) and not u.get("preview_role")
def can_edit_all(u): return bool(u.get("is_platform_admin")) or is_hr(u)
def _me(u): return q("SELECT * FROM people WHERE username=?", (u["username"],), one=True)
def can_edit(u, p): return can_edit_all(u) or bool(p.get("username") and p["username"] == u["username"])

def _date(s):
    s = (s or "").strip()
    if not s: return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")

def person(pid):
    p = q("SELECT * FROM people WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "Person not found")
    return p

def would_cycle(pid, manager_id):
    """True when making manager_id the manager of pid creates a loop (pid itself, or someone in pid's reporting subtree)."""
    if not manager_id or not pid: return False
    if int(manager_id) == int(pid): return True
    m = {r["id"]: r["manager_id"] for r in q("SELECT id, manager_id FROM people")}
    cur, seen = int(manager_id), set()
    while cur and cur not in seen:
        if cur == int(pid): return True
        seen.add(cur); cur = m.get(cur)
    return False

def chain(pid):
    m = {r["id"]: r for r in q("SELECT id, full_name, title, manager_id FROM people")}
    out, cur, seen = [], (m.get(pid) or {}).get("manager_id"), set()
    while cur and cur in m and cur not in seen:
        seen.add(cur); out.append(m[cur]); cur = m[cur]["manager_id"]
    return list(reversed(out))

_HW_SQL = {
    1: "SELECT id, name, model, serial, asset_tag, lifecycle_state, lifecycle_updated FROM assets WHERE lifecycle_state='Assigned' AND lower(trim(assigned_to)) IN (?) ORDER BY lower(name)",
    2: "SELECT id, name, model, serial, asset_tag, lifecycle_state, lifecycle_updated FROM assets WHERE lifecycle_state='Assigned' AND lower(trim(assigned_to)) IN (?,?) ORDER BY lower(name)",
    3: "SELECT id, name, model, serial, asset_tag, lifecycle_state, lifecycle_updated FROM assets WHERE lifecycle_state='Assigned' AND lower(trim(assigned_to)) IN (SELECT value FROM json_each(?)) ORDER BY lower(name)",
}

def hardware(p, all_orgs=False):
    """Stockroom assets assigned to this person (assets.assigned_to matches login, name or work email). The profile card respects the
    viewer's tenant scope; all_orgs=True (Send to IT, HR / global admin only) lists every assigned asset so IT can recover it."""
    keys = [x.lower() for x in (p.get("username"), p.get("full_name"), p.get("work_email")) if x]
    if not keys: return []
    if all_orgs:
        from . import tenancy as ten
        with ten.as_org_scope(None): return hardware(p)
    try:
        return q(_HW_SQL[len(keys)] if len(keys) < 3 else _HW_SQL[3], tuple(keys) if len(keys) < 3 else (json.dumps(keys),))
    except Exception: return []

def teams_of(pid):
    return q("SELECT t.id, t.name, t.kind, t.queue_name, t.role_group, m.member_role FROM team_members m JOIN teams t ON t.id=m.team_id WHERE m.person_id=? ORDER BY lower(t.name)", (pid,))
def customers_of(pid):
    return q("SELECT o.id, o.name, c.role_hint FROM people_customers c JOIN orgs o ON o.id=c.org_id WHERE c.person_id=? ORDER BY lower(o.name)", (pid,))

def queue_members(queue_name, org_id=None):
    """Feed for routing / on-call / project pickers: active directory people (with a login) on the team owning a ticket queue,
    optionally only those assigned to a customer. -> [{username, full_name, title, member_role}] leads first, then alphabetical."""
    sql = ("SELECT DISTINCT p.username, p.full_name, p.title, m.member_role FROM teams t JOIN team_members m ON m.team_id=t.id JOIN people p ON p.id=m.person_id "
           "WHERE t.active=1 AND (t.queue_name=? OR t.name=?) AND p.username IS NOT NULL AND p.status IN ('Active','Onboarding')")
    args = [queue_name, queue_name]
    if org_id: sql += " AND p.id IN (SELECT person_id FROM people_customers WHERE org_id=?)"; args.append(org_id)
    rows = q(sql, tuple(args))
    return sorted(rows, key=lambda r: (r["member_role"] != "Lead", (r["full_name"] or "").lower()))

def suggest(kind, p, value, detail, who):
    """Queue a role / customer-access suggestion (never applied automatically). Skips when already true or already pending."""
    un = p.get("username")
    if not un: return
    usr = q("SELECT groups FROM users WHERE username=?", (un,), one=True)
    if not usr: return
    if kind == "role":
        from ..db import canon_groups
        if value in canon_groups(usr["groups"]): return
    if kind == "customer" and q("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (un, int(value)), one=True): return
    if q("SELECT 1 FROM people_sync_queue WHERE kind=? AND username=? AND value=? AND status='Pending'", (kind, un, str(value)), one=True): return
    ex("INSERT INTO people_sync_queue(kind, person_id, username, value, detail, status, who, ts) VALUES(?,?,?,?,?,'Pending',?,?)", (kind, p["id"], un, str(value), detail[:300], who, now()))

def tree(rows):
    """-> (roots, kids map) for the org chart; people whose manager is outside the filtered set become roots."""
    ids = {r["id"] for r in rows}; kids = {}
    for r in rows: kids.setdefault(r["manager_id"] if r["manager_id"] in ids else None, []).append(r)
    for v in kids.values(): v.sort(key=lambda r: (r["full_name"] or "").lower())
    return kids.get(None, []), kids

def _clean(form):
    vals = {k: (form.get(k) or "").strip()[:200] for k in FIELDS}
    return vals

def _save_fields(u, p, form, full=True):
    vals = _clean(form)
    pii_guard.reject("people", *vals.values(), form.get("username", ""), who=u["username"])
    if full and not vals["full_name"]: raise HTTPException(400, "A display name is required")
    st = form.get("status") or "Active"
    if st not in STATUSES: raise HTTPException(400, "Unknown employment status")
    mid = int(form["manager_id"]) if str(form.get("manager_id") or "").isdigit() else None
    if p and would_cycle(p["id"], mid): raise HTTPException(400, "That manager reports (directly or indirectly) to this person. Pick someone outside their reporting line.")
    if mid and not q("SELECT 1 FROM people WHERE id=?", (mid,), one=True): raise HTTPException(400, "Manager not found")
    un = (form.get("username") or "").strip() or None
    if un and not q("SELECT 1 FROM users WHERE username=?", (un,), one=True): raise HTTPException(400, "No MMIT login with that username")
    if un and q("SELECT 1 FROM people WHERE username=? AND id<>?", (un, p["id"] if p else 0), one=True): raise HTTPException(400, "That MMIT login is already linked to another person")
    pt = form.get("person_type") or "Employee"
    return dict(vals, status=st, manager_id=mid, username=un, person_type=pt if pt in TYPES else "Employee", start_date=_date(form.get("start_date")), end_date=_date(form.get("end_date")))

# ---------- pages ----------
@router.get("/people", response_class=HTMLResponse)
def people_list(request: Request, q_: str = Query("", alias="q"), dept: str = "", loc: str = "", status: str = "", team: str = "", view: str = "directory", msg: str = "", u=Depends(user)):
    staff(u)
    sql, args = "SELECT p.*, m.full_name manager_name FROM people p LEFT JOIN people m ON m.id=p.manager_id WHERE 1=1", []
    if q_.strip():
        like = f"%{q_.strip()}%"; sql += " AND (p.full_name LIKE ? OR p.title LIKE ? OR p.department LIKE ? OR p.work_email LIKE ? OR p.work_phone LIKE ?)"; args += [like] * 5
    if dept: sql += " AND p.department=?"; args.append(dept)
    if loc: sql += " AND p.location=?"; args.append(loc)
    if status: sql += " AND p.status=?"; args.append(status)
    else: sql += " AND p.status<>'Offboarded'"
    if team.isdigit(): sql += " AND p.id IN (SELECT person_id FROM team_members WHERE team_id=?)"; args.append(int(team))
    rows = q(sql + " ORDER BY lower(p.full_name)", tuple(args))
    tm = {}
    for r in q("SELECT m.person_id, t.name FROM team_members m JOIN teams t ON t.id=m.team_id ORDER BY lower(t.name)"): tm.setdefault(r["person_id"], []).append(r["name"])
    for r in rows: r["teams"] = tm.get(r["id"], [])
    teams = q("SELECT t.*, (SELECT COUNT(*) FROM team_members m WHERE m.team_id=t.id) n, l.full_name lead_name FROM teams t LEFT JOIN people l ON l.id=t.lead_person_id ORDER BY lower(t.name)")
    allp = q("SELECT id, full_name, department, location FROM people ORDER BY lower(full_name)")
    sugg = q("SELECT s.*, p.full_name FROM people_sync_queue s LEFT JOIN people p ON p.id=s.person_id WHERE s.status='Pending' ORDER BY s.id") if u.get("is_platform_admin") else []
    from .. import listview
    PEOPLE_COLS = [("full_name", "Name"), ("title", "Title"), ("department", "Department"), ("location", "Location"),
                   ("status", "Status", "enum", tuple(STATUSES)), ("person_type", "Type", "enum", tuple(TYPES))]
    L = listview.build_py(request, rows, PEOPLE_COLS, "full_name", "asc", me=u["username"], keep_keys=("view", "dept", "loc", "status", "team"))
    return render(request, "people.html", u, L=L, rows=L["rows"], teams=teams, allp=allp, q=q_, dept=dept, loc=loc, status=status, team=team, msg=msg,
                  view=view if view in ("directory", "teams") else "directory", statuses=STATUSES, types=TYPES, kinds=TEAM_KINDS, sugg=sugg,
                  depts=sorted({p["department"] for p in allp if p["department"]}, key=str.lower), locs=sorted({p["location"] for p in allp if p["location"]}, key=str.lower),
                  edit_all=can_edit_all(u), logins=q("SELECT username FROM users WHERE username NOT IN (SELECT username FROM people WHERE username IS NOT NULL) ORDER BY lower(username)") if can_edit_all(u) else [],
                  letters=sorted({(r["full_name"] or "?")[0].upper() for r in rows}))

@router.get("/people.csv")
def people_csv(u=Depends(user)):
    staff(u)
    b = io.StringIO(); w = csv.writer(b); w.writerow(["Name", "Title", "Department", "Work email", "Work phone", "Location", "Timezone", "Manager", "Status"])
    for r in q("SELECT p.*, m.full_name mn FROM people p LEFT JOIN people m ON m.id=p.manager_id ORDER BY lower(p.full_name)"):
        w.writerow([r["full_name"], r["title"] or "", r["department"] or "", r["work_email"] or "", r["work_phone"] or "", r["location"] or "", r["timezone"] or "", r["mn"] or "", r["status"]])
    return Response(b.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=people-directory.csv"})

@router.post("/people/new")
async def people_new(request: Request, u=Depends(user)):
    staff(u)
    if not can_edit_all(u): raise HTTPException(403, "Only HR or a global administrator adds people to the directory")
    f = dict(await request.form()); v = _save_fields(u, None, f)
    pid = ex("INSERT INTO people(org_id, username, employee_ref, full_name, title, department, work_email, work_phone, location, timezone, manager_id, status, person_type, start_date, end_date, updated_by, updated_ts, created) "
             "VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (v["username"], v["employee_ref"] or None, v["full_name"], v["title"], v["department"], v["work_email"], v["work_phone"], v["location"], v["timezone"],
             v["manager_id"], v["status"], v["person_type"], v["start_date"], v["end_date"], u["username"], now(), now()))
    audit(u, f"people: added person #{pid}"); return go(f"/people/{pid}", f"{v['full_name']} added to the directory")

@router.post("/people/import-logins")
def people_import(u=Depends(user)):
    """One click: a work-directory stub for every staff login that has no person yet (name + work email only). Idempotent."""
    staff(u)
    if not can_edit_all(u): raise HTTPException(403, "Only HR or a global administrator adds people")
    n = 0
    for r in q("SELECT username, name, email, groups FROM users WHERE username NOT IN (SELECT username FROM people WHERE username IS NOT NULL) ORDER BY username"):
        if _nav.is_customer_only({"username": r["username"], "groups": r["groups"] or ""}): continue
        ex("INSERT INTO people(org_id, username, full_name, work_email, status, updated_by, updated_ts, created) VALUES(NULL,?,?,?,'Active',?,?,?)",
           (r["username"], (r["name"] or r["username"])[:200], (r["email"] or "")[:200], u["username"], now(), now())); n += 1
    audit(u, f"people: imported {n} staff logins"); return go("/people", f"Added {n} staff login(s) to the directory")

@router.get("/people/org-chart", response_class=HTMLResponse)
def org_chart(request: Request, dept: str = "", loc: str = "", u=Depends(user)):
    staff(u)
    allp = q("SELECT id, full_name, title, department, location, manager_id, status FROM people WHERE status<>'Offboarded' ORDER BY lower(full_name)")
    rows = [p for p in allp if (not dept or p["department"] == dept) and (not loc or p["location"] == loc)]
    roots, kids = tree(rows)
    return render(request, "people_org.html", u, roots=roots, kids=kids, n=len(rows), dept=dept, loc=loc,
                  depts=sorted({p["department"] for p in allp if p["department"]}, key=str.lower), locs=sorted({p["location"] for p in allp if p["location"]}, key=str.lower))

@router.get("/people/org-chart.json")
def org_chart_json(u=Depends(user)):
    staff(u)
    return JSONResponse([{k: r[k] for k in ("id", "full_name", "title", "department", "location", "manager_id")} for r in q("SELECT * FROM people WHERE status<>'Offboarded' ORDER BY lower(full_name)")])

@router.get("/people/{pid:int}", response_class=HTMLResponse)
def person_view(request: Request, pid: int, msg: str = "", u=Depends(user)):
    staff(u); p = person(pid)
    mgr = q("SELECT id, full_name, title FROM people WHERE id=?", (p["manager_id"],), one=True) if p["manager_id"] else None
    reports = q("SELECT id, full_name, title, status FROM people WHERE manager_id=? ORDER BY lower(full_name)", (pid,))
    from . import hr as _hr
    tickets = {k: _hr.ticket_ref(p.get(k)) for k in ("it_onboard_ticket_id", "it_offboard_ticket_id") if p.get(k) and _hr.can_send_person(u)}
    return render(request, "person.html", u, p=p, mgr=mgr, reports=reports, chain=chain(pid), teams=teams_of(pid), custs=customers_of(pid), hw=hardware(p), msg=msg,
                  statuses=STATUSES, types=TYPES, edit=can_edit(u, p), edit_all=can_edit_all(u), roles=MEMBER_ROLES, tickets=tickets,
                  send_it=_hr.can_send_person(u), all_teams=q("SELECT id, name FROM teams WHERE active=1 ORDER BY lower(name)"),
                  orgs=q("SELECT id, name FROM orgs ORDER BY lower(name)") if can_edit_all(u) else [],
                  managers=[m for m in q("SELECT id, full_name FROM people WHERE status<>'Offboarded' ORDER BY lower(full_name)") if not would_cycle(pid, m["id"])],
                  logins=q("SELECT username FROM users WHERE username NOT IN (SELECT username FROM people WHERE username IS NOT NULL AND id<>?) ORDER BY lower(username)", (pid,)) if can_edit_all(u) else [])

@router.post("/people/{pid:int}/save")
async def person_save(request: Request, pid: int, u=Depends(user)):
    staff(u); p = person(pid)
    if not can_edit(u, p): raise HTTPException(403, "You can edit only your own work contact details")
    f = dict(await request.form())
    if not can_edit_all(u):   # self-service: own work phone, location and timezone only
        v = {k: (f.get(k) or "").strip()[:200] for k in ("work_phone", "location", "timezone")}
        pii_guard.reject("people", *v.values(), who=u["username"])
        ex("UPDATE people SET work_phone=?, location=?, timezone=?, updated_by=?, updated_ts=? WHERE id=?", (v["work_phone"], v["location"], v["timezone"], u["username"], now(), pid))
    else:
        v = _save_fields(u, p, f)
        ex("UPDATE people SET username=?, employee_ref=?, full_name=?, title=?, department=?, work_email=?, work_phone=?, location=?, timezone=?, manager_id=?, status=?, person_type=?, start_date=?, end_date=?, updated_by=?, updated_ts=? WHERE id=?",
           (v["username"], v["employee_ref"] or None, v["full_name"], v["title"], v["department"], v["work_email"], v["work_phone"], v["location"], v["timezone"], v["manager_id"], v["status"], v["person_type"],
            v["start_date"], v["end_date"], u["username"], now(), pid))
        if p["status"] != v["status"] and v["status"] == "Offboarded" and v["username"]:
            suggest("disable", dict(p, username=v["username"]), v["username"], f"{v['full_name']} is Offboarded: disable MMIT login {v['username']}", u["username"])
    audit(u, f"people: updated person #{pid}"); return go(f"/people/{pid}", "Saved")

@router.post("/people/{pid:int}/team")
def person_team(pid: int, u=Depends(user), team_id: int = Form(...), member_role: str = Form("Member"), remove: str = Form("")):
    staff(u); p = person(pid)
    if not can_edit_all(u): raise HTTPException(403, "Only HR or a global administrator changes team membership")
    t = q("SELECT * FROM teams WHERE id=?", (team_id,), one=True)
    if not t: raise HTTPException(404, "Team not found")
    if remove:
        ex("DELETE FROM team_members WHERE team_id=? AND person_id=?", (team_id, pid)); audit(u, f"people: removed person #{pid} from team #{team_id}"); return go(f"/people/{pid}", f"Removed from {t['name']}")
    ex("INSERT INTO team_members(team_id, person_id, member_role, ts) VALUES(?,?,?,?) ON CONFLICT(team_id, person_id) DO UPDATE SET member_role=excluded.member_role",
       (team_id, pid, member_role if member_role in MEMBER_ROLES else "Member", now()))
    if t.get("role_group"): suggest("role", p, t["role_group"], f"{p['full_name']} joined {t['name']}: add role {t['role_group']} to login {p.get('username')}", u["username"])
    audit(u, f"people: person #{pid} joined team #{team_id}"); return go(f"/people/{pid}", f"Added to {t['name']}" + (" (role change suggested to a global admin, not applied)" if t.get("role_group") else ""))

@router.post("/people/{pid:int}/customer")
def person_customer(pid: int, u=Depends(user), org_id: int = Form(...), remove: str = Form("")):
    staff(u); p = person(pid)
    if not can_edit_all(u): raise HTTPException(403, "Only HR or a global administrator changes customer assignments")
    o = q("SELECT id, name FROM orgs WHERE id=?", (org_id,), one=True)
    if not o: raise HTTPException(404, "Customer not found")
    if remove:
        ex("DELETE FROM people_customers WHERE person_id=? AND org_id=?", (pid, org_id)); audit(u, f"people: person #{pid} unassigned from org #{org_id}"); return go(f"/people/{pid}", f"Removed from {o['name']}")
    ex("INSERT OR IGNORE INTO people_customers(person_id, org_id, role_hint, ts) VALUES(?,?,'operator',?)", (pid, org_id, now()))
    suggest("customer", p, org_id, f"{p['full_name']} assigned to {o['name']}: add login {p.get('username')} to that customer as operator", u["username"])
    audit(u, f"people: person #{pid} assigned to org #{org_id}"); return go(f"/people/{pid}", f"Assigned to {o['name']} (access change suggested, not applied)")

@router.post("/people/teams/new")
def team_new(u=Depends(user), name: str = Form(...), kind: str = Form("Team"), queue_name: str = Form(""), role_group: str = Form(""), description: str = Form(""), lead_person_id: str = Form("")):
    staff(u)
    if not can_edit_all(u): raise HTTPException(403, "Only HR or a global administrator manages teams")
    pii_guard.reject("people", name, description, queue_name, who=u["username"])
    from ..db import GROUPS
    if not name.strip(): return go("/people?view=teams", "A team name is required")
    if q("SELECT 1 FROM teams WHERE org_id IS NULL AND name=?", (name.strip(),), one=True): return go("/people?view=teams", "A team with that name already exists")
    tid = ex("INSERT INTO teams(org_id, name, kind, queue_name, role_group, description, lead_person_id) VALUES(NULL,?,?,?,?,?,?)",
             (name.strip()[:120], kind if kind in TEAM_KINDS else "Team", queue_name.strip()[:80] or None, role_group if role_group in GROUPS and role_group not in ("Admin", "Customer", "HR") else None,
              description.strip()[:300], int(lead_person_id) if lead_person_id.isdigit() else None))
    audit(u, f"people: team #{tid} created"); return go("/people?view=teams", f"Team {name.strip()} created")

@router.post("/people/suggestions/{sid:int}")
def suggestion_act(sid: int, u=Depends(user), action: str = Form(...)):
    """Global admin applies or dismisses one suggestion (audit-logged). The directory never changes logins by itself."""
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    s = q("SELECT * FROM people_sync_queue WHERE id=? AND status='Pending'", (sid,), one=True)
    if not s: raise HTTPException(404, "Suggestion not found")
    if action == "apply":
        from ..db import canon_groups
        usr = q("SELECT * FROM users WHERE username=?", (s["username"],), one=True)
        if not usr: raise HTTPException(404, "Login not found")
        if s["kind"] == "role": ex("UPDATE users SET groups=? WHERE username=?", (",".join(canon_groups(usr["groups"]) + [s["value"]]), s["username"]))
        elif s["kind"] == "customer": ex("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (s["username"], int(s["value"])))
        elif s["kind"] == "disable": ex("UPDATE users SET active=0 WHERE username=?", (s["username"],))
    ex("UPDATE people_sync_queue SET status=?, done_by=?, done_ts=? WHERE id=?", ("Applied" if action == "apply" else "Dismissed", u["username"], now(), sid))
    audit(u, f"people: suggestion #{sid} ({s['kind']} for {s['username']}) {'applied' if action == 'apply' else 'dismissed'}")
    return go("/people", "Suggestion " + ("applied" if action == "apply" else "dismissed"))

JINJA = {"people_queue_members": queue_members}


# ── Pillar 139: Workforce Directory & Operational Team Ownership Hygiene ──────

def audit_people_team_ownership(*, top_n: int = 25) -> dict:
    """Audit people and teams for departed/terminated personnel without offboarding tickets and active operational teams without a lead."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        ppl = [dict(r) for r in q("SELECT id, full_name, status, end_date, it_offboard_ticket_id FROM people LIMIT 500")]
    except Exception:
        ppl = []
    try:
        tms = [dict(r) for r in q("SELECT id, name, lead_person_id, active FROM teams WHERE active=1 LIMIT 500")]
    except Exception:
        tms = []
    no_offboard = [x for x in ppl if (x.get("status") or "").lower() in ("terminated", "offboarded", "departed", "inactive") and x.get("it_offboard_ticket_id") is None]
    headless_teams = [t for t in tms if t.get("lead_person_id") is None]
    findings = []
    for x in no_offboard[:top_n]:
        findings.append({
            "severity": "high",
            "category": "departed_person_missing_offboard_ticket",
            "person_id": x.get("id"),
            "detail": f"Personnel record '{x.get('full_name')}' (status='{x.get('status')}') has no linked it_offboard_ticket_id.",
        })
    for t in headless_teams[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "active_team_missing_lead",
            "team_id": t.get("id"),
            "detail": f"Active operational team '{t.get('name')}' has no lead_person_id assigned.",
        })
    score = 100
    score -= min(55, len(no_offboard) * 20)
    score -= min(35, len(headless_teams) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.people_team_ownership.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_people": len(ppl),
            "missing_offboard_ticket": len(no_offboard),
            "active_teams": len(tms),
            "teams_missing_lead": len(headless_teams),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/people-team-ownership-audit")
def api_people_team_ownership_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_people_team_ownership(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Workforce Directory & Operational Team Ownership Hygiene ({data['grade']} / {data['score']})",
            f"- People: {sm['total_people']} (missing offboard ticket {sm['missing_offboard_ticket']}) | Active Teams: {sm['active_teams']} (missing lead {sm['teams_missing_lead']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
