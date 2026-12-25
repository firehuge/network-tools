"""E-07 Timekeeping, labor distribution and utilization (BETA). Generic DCAA-style expectations, not legal advice.

* Employees record their own time daily on charge codes (direct and indirect: Overhead / G&A, B&P, IR&D, Leave) - total time, not just billable.
  charge_codes gains kind, contract_id, clin_id, valid_from, valid_to, allowed (JSON usernames or "team:<name>") and billable; the ts_codes view
  shows them with the old start_date / end_date as defaults. Charging outside the valid dates or the allow-list is refused.
* An entry made more than ts_late_days business days (default 1) after the day worked needs a late reason and shows on the late report.
* ts_entries is append-only (UPDATE / DELETE blocked by triggers, same pattern as fin_events). A correction is a reversing row plus a new row,
  both with the reason, who and when; the original stays readable. A change on a Certified or Approved sheet reopens it for re-approval.
* Timesheet periods (setting ts_period: weekly, Monday-Sunday, or semimonthly) are certified by the employee and approved by their supervisor
  (people.manager_id), both e-signed through approvals.sign (re-auth, hash-chained ledger; kinds tscert / tsapprove). Nobody approves their own sheet.
* Existing time_entries rows are copied in as historical rows (time_entries itself is kept) and project task deletion no longer deletes time.
  Time on a project task entered here is mirrored into time_entries, so project actuals keep working.
* Reports: labor distribution (code / CLIN / contract / person), utilization (direct hours / available hours), missing and late timesheets,
  corrections log for auditors (CSV / XLSX). Hours only: rates are never shown here. Customer-side accounts get 403. No AI, no network."""
import csv, datetime as dt, io, json
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, Response
from ..db import q, ex, now, conn
from ..main import user, render, audit
from ..main_p2 import go, setting
from . import entroles as R

router = APIRouter()
CODE_KINDS = ["Direct", "Indirect", "B&P", "IR&D", "Leave"]
CC_COLS = [("kind", "TEXT DEFAULT 'Direct'"), ("contract_id", "INTEGER"), ("clin_id", "INTEGER"), ("valid_from", "TEXT"), ("valid_to", "TEXT"),
           ("allowed", "TEXT DEFAULT '[]'"), ("billable", "INTEGER DEFAULT 1")]
SCHEMA = """
CREATE TABLE IF NOT EXISTS ts_sheets(id INTEGER PRIMARY KEY, person_id INTEGER, username TEXT NOT NULL, period_start TEXT NOT NULL, period_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Open', certified_esign_id INTEGER, approved_esign_id INTEGER, approver TEXT, certified_ts TEXT, approved_ts TEXT, UNIQUE(username, period_start));
CREATE TABLE IF NOT EXISTS ts_entries(id INTEGER PRIMARY KEY, sheet_id INTEGER, username TEXT NOT NULL, day TEXT NOT NULL, code_id INTEGER, task_id INTEGER, hours REAL NOT NULL,
  note TEXT, entered_ts TEXT NOT NULL, late_reason TEXT, reverses_id INTEGER, reason TEXT, who TEXT, historical INTEGER DEFAULT 0, legacy_id INTEGER UNIQUE);
CREATE INDEX IF NOT EXISTS ix_ts_entries_day ON ts_entries(day);
CREATE INDEX IF NOT EXISTS ix_ts_entries_sheet ON ts_entries(sheet_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_ts_entries_reverses ON ts_entries(reverses_id) WHERE reverses_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS ts_events(id INTEGER PRIMARY KEY, sheet_id INTEGER, entry_id INTEGER, kind TEXT NOT NULL, who TEXT, detail TEXT, esign_id INTEGER, ts TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS ts_entries_no_update BEFORE UPDATE ON ts_entries BEGIN SELECT RAISE(ABORT, 'ts_entries is append-only: correct with a reversing entry'); END;
CREATE TRIGGER IF NOT EXISTS ts_entries_no_delete BEFORE DELETE ON ts_entries BEGIN SELECT RAISE(ABORT, 'ts_entries is append-only: correct with a reversing entry'); END;
CREATE TRIGGER IF NOT EXISTS ts_events_no_update BEFORE UPDATE ON ts_events BEGIN SELECT RAISE(ABORT, 'ts_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ts_events_no_delete BEFORE DELETE ON ts_events BEGIN SELECT RAISE(ABORT, 'ts_events is append-only'); END;
"""
VIEW = ("CREATE VIEW IF NOT EXISTS ts_codes AS SELECT id, org_id, code, description, status, COALESCE(kind, 'Direct') kind, contract_id, clin_id, "
        "COALESCE(valid_from, start_date) valid_from, COALESCE(valid_to, end_date) valid_to, COALESCE(allowed, '[]') allowed, COALESCE(billable, 1) billable FROM charge_codes")
INTERNAL = ("ts_sheets", "ts_entries", "ts_events", "ts_codes")
try:
    from . import tenancy as _ten
    for _t in INTERNAL: _ten.EXTRA_TABLE_RULES[_t] = "in_scope(-1)"   # timesheets are provider-internal
    _ten.MODULE_ACCESS.setdefault("/time", "system_only")
except Exception: pass
try:
    from . import approvals as _ap
    _ap.SNAPSHOT_HOOKS["tscert"] = lambda kind, ref: sheet_snapshot(ref)
    _ap.SNAPSHOT_HOOKS["tsapprove"] = lambda kind, ref: sheet_snapshot(ref)
    _ap.REQUESTER_HOOKS["tscert"] = lambda obj: None
    _ap.REQUESTER_HOOKS["tsapprove"] = lambda obj: (obj.get("sheet") or {}).get("username")
    _ap.MEANING["tscert"] = "I certify that this timesheet is accurate and complete"
    _ap.MEANING["tsapprove"] = "I approve this timesheet as the employee's supervisor"
except Exception: pass


def _raw(sql, args=()):
    """Unscoped read (charge codes belong to customer orgs, but every staff member charges time to them)."""
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _cols(t):
    try: return {r["name"] for r in _raw(f"PRAGMA table_info({t})")}
    except Exception: return set()


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        c.execute("CREATE TABLE IF NOT EXISTS charge_codes(id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, code TEXT NOT NULL, description TEXT, start_date TEXT, end_date TEXT, "
                  "status TEXT DEFAULT 'active', is_default INTEGER DEFAULT 0, ts TEXT)")
        have = {r[1] for r in c.execute("PRAGMA table_info(charge_codes)").fetchall()}
        for col, decl in CC_COLS:
            if col not in have: c.execute(f"ALTER TABLE charge_codes ADD COLUMN {col} {decl}")
        c.execute(VIEW)
    import_legacy()


def import_legacy():
    """Copy time_entries rows not seen yet into ts_entries as historical rows (time_entries is left as it is). Idempotent via legacy_id."""
    if not _cols("time_entries"): return 0
    with conn() as c:
        cur = c.execute("INSERT OR IGNORE INTO ts_entries(sheet_id, username, day, code_id, task_id, hours, note, entered_ts, who, historical, legacy_id) "
                        "SELECT NULL, COALESCE(who, ''), COALESCE(day, ''), NULL, task_id, COALESCE(hours, 0), note, ?, 'migration', 1, id FROM time_entries "
                        "WHERE id NOT IN (SELECT legacy_id FROM ts_entries WHERE legacy_id IS NOT NULL)", (now(),))
        return cur.rowcount or 0


_last = {"day": None}
def tick():
    d = dt.date.today().isoformat()
    if _last["day"] != d:
        _last["day"] = d
        try: import_legacy()
        except Exception: pass


# ---------------- rules ----------------
def _d(s):
    try: return dt.date.fromisoformat(str(s)[:10])
    except (TypeError, ValueError): return None


def period_for(day):
    d = _d(day)
    if setting("ts_period", "weekly") == "semimonthly":
        if d.day <= 15: return d.replace(day=1), d.replace(day=15)
        nxt = (d.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
        return d.replace(day=16), nxt - dt.timedelta(days=1)
    s = d - dt.timedelta(days=d.weekday())
    return s, s + dt.timedelta(days=6)


def business_days_between(a, b):
    """Weekdays in (a, b]: entering Monday's time on Tuesday = 1, on Wednesday = 2."""
    a, b = _d(a), _d(b); n = 0; x = a
    while x < b:
        x += dt.timedelta(days=1)
        if x.weekday() < 5: n += 1
    return n


def business_days(start, end):
    s, e = _d(start), _d(end); n = 0; x = s
    while x <= e:
        if x.weekday() < 5: n += 1
        x += dt.timedelta(days=1)
    return n


def late_days(): 
    try: return max(0, int(setting("ts_late_days", "1")))
    except ValueError: return 1


def hours_per_day():
    try: return float(setting("ts_hours_per_day", "8"))
    except ValueError: return 8.0


def code(cid):
    r = _raw("SELECT * FROM ts_codes WHERE id=?", (cid,))
    return r[0] if r else None


def _teams_of(username):
    if not _cols("team_members") or not _cols("people"): return set()
    return {r["name"] for r in _raw("SELECT t.name FROM teams t JOIN team_members m ON m.team_id=t.id JOIN people p ON p.id=m.person_id WHERE p.username=?", (username,))}


def code_problem(c, username, day):
    """None when username may charge code c on day, else a clear message."""
    if not c: return "Unknown charge code"
    if (c.get("status") or "active").lower() not in ("active", ""): return f"Charge code {c['code']} is {c['status']}"
    if c.get("valid_from") and day < c["valid_from"][:10]: return f"Charge code {c['code']} is not valid before {c['valid_from'][:10]}"
    if c.get("valid_to") and day > c["valid_to"][:10]: return f"Charge code {c['code']} expired on {c['valid_to'][:10]}"
    try: allowed = [str(x) for x in json.loads(c.get("allowed") or "[]")]
    except (ValueError, TypeError): allowed = []
    if allowed and username not in allowed and not ({"team:" + t for t in _teams_of(username)} & set(allowed)):
        return f"You are not on the allow-list for charge code {c['code']}"
    return None


def codes_for(username, day=None):
    day = day or dt.date.today().isoformat()
    return [c for c in _raw("SELECT * FROM ts_codes ORDER BY code") if not code_problem(c, username, day)]


def person_id(username):
    if not _cols("people"): return None
    r = _raw("SELECT id FROM people WHERE username=? ORDER BY id LIMIT 1", (username,))
    return r[0]["id"] if r else None


def manager_of(username):
    if not _cols("people"): return None
    r = _raw("SELECT m.username FROM people p JOIN people m ON m.id=p.manager_id WHERE p.username=? ORDER BY p.id LIMIT 1", (username,))
    return r[0]["username"] if r else None


def reports_of(username):
    if not _cols("people"): return set()
    return {r["username"] for r in _raw("SELECT p.username FROM people p JOIN people m ON m.id=p.manager_id WHERE m.username=? AND p.username IS NOT NULL", (username,))}


def sheet(username, day, create=True):
    s, e = period_for(day)
    r = _raw("SELECT * FROM ts_sheets WHERE username=? AND period_start=?", (username, s.isoformat()))
    if r or not create: return r[0] if r else None
    with conn() as c:
        c.execute("INSERT OR IGNORE INTO ts_sheets(person_id, username, period_start, period_end, status) VALUES(?,?,?,?, 'Open')", (person_id(username), username, s.isoformat(), e.isoformat()))
    return _raw("SELECT * FROM ts_sheets WHERE username=? AND period_start=?", (username, s.isoformat()))[0]


def get_sheet(sid):
    r = _raw("SELECT * FROM ts_sheets WHERE id=?", (sid,))
    return r[0] if r else None


def event(sheet_id, kind, who, detail="", entry_id=None, esign_id=None):
    with conn() as c:
        c.execute("INSERT INTO ts_events(sheet_id, entry_id, kind, who, detail, esign_id, ts) VALUES(?,?,?,?,?,?,?)", (sheet_id, entry_id, kind, who, (detail or "")[:1000], esign_id, now()))


def _reopen(sh, who, why):
    if sh and sh["status"] in ("Certified", "Approved"):
        with conn() as c: c.execute("UPDATE ts_sheets SET status='Reopened' WHERE id=?", (sh["id"],))
        event(sh["id"], "reopen", who, f"was {sh['status']}: {why}")


def sheet_entries(sid):
    return _raw("SELECT e.*, c.code, c.kind FROM ts_entries e LEFT JOIN ts_codes c ON c.id=e.code_id WHERE e.sheet_id=? ORDER BY e.day, e.id", (sid,))


def live_entries(sid):
    """Entries in force: not a reversal and not reversed."""
    rows = sheet_entries(sid); rev = {r["reverses_id"] for r in rows if r["reverses_id"]}
    return [r for r in rows if not r["reverses_id"] and r["id"] not in rev]


def sheet_snapshot(ref):
    sh = get_sheet(int(ref)) or {}
    return {"sheet": {k: sh.get(k) for k in ("id", "username", "period_start", "period_end")},
            "entries": [[e["id"], e["day"], e["code_id"], e["task_id"], e["hours"], e["reverses_id"]] for e in sheet_entries(int(ref))] if sh else []}


def _insert(c, username, day, code_id, task_id, hours, note, late_reason, reverses_id, reason, who, sheet_id):
    legacy = None
    if task_id:   # mirror project task time so project actuals stay right
        legacy = c.execute("INSERT INTO time_entries(task_id, who, day, hours, note) VALUES(?,?,?,?,?)", (task_id, username, day, hours, (note or "")[:500])).lastrowid
    return c.execute("INSERT INTO ts_entries(sheet_id, username, day, code_id, task_id, hours, note, entered_ts, late_reason, reverses_id, reason, who, legacy_id) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (sheet_id, username, day, code_id, task_id, hours, (note or "")[:500], now(), (late_reason or None), reverses_id,
                                                         (reason or None), who, legacy)).lastrowid


def add_entry(u, day, code_id, hours, note="", task_id=None, late_reason="", today=None):
    """-> (entry id, None) or (None, error). The employee enters their own time."""
    un = u["username"]; d = _d(day); today = _d(today) or dt.date.today()
    if not d: return None, "Enter the day as YYYY-MM-DD"
    try: h = float(hours)
    except (TypeError, ValueError): return None, "Hours must be a number"
    if not (0 < h <= 24): return None, "Hours must be more than 0 and at most 24"
    c = code(code_id); err = code_problem(c, un, d.isoformat())
    if err: return None, err
    if d > today and c["kind"] != "Leave": return None, "Only planned leave can be entered for a future day"
    late = business_days_between(d, today) > late_days() if d <= today else False
    if late and not (late_reason or "").strip():
        return None, f"This entry is late (more than {late_days()} business day(s) after {d.isoformat()}): give a late reason"
    tot = _raw("SELECT COALESCE(SUM(hours), 0) h FROM ts_entries WHERE username=? AND day=?", (un, d.isoformat()))[0]["h"]
    if tot + h > 24: return None, f"That would put {d.isoformat()} over 24 hours"
    if task_id and not _raw("SELECT 1 FROM tasks WHERE id=?", (task_id,)): return None, "Unknown project task"
    sh = sheet(un, d.isoformat())
    with conn() as k:
        eid = _insert(k, un, d.isoformat(), c["id"], task_id, h, note, late_reason.strip() if late else None, None, None, un, sh["id"])
    _reopen(sh, un, f"entry #{eid} added")
    audit(u, f"timesheet entry #{eid} {d.isoformat()} {c['code']} {h}h" + (" (late)" if late else ""))
    return eid, None


def correct_entry(u, entry_id, hours, reason, code_id=None, note=None):
    """-> ((reversal id, new id or None), None) or (None, error). Reversal row + replacement row, both carrying the reason."""
    un = u["username"]
    if not (reason or "").strip(): return None, "A correction needs a reason"
    o = _raw("SELECT * FROM ts_entries WHERE id=?", (entry_id,))
    if not o or o[0]["username"] != un: return None, "You can only correct your own entries"
    o = o[0]
    if o["reverses_id"] or o["historical"]: return None, "That row can't be corrected (it is a reversal or a historical import)"
    if _raw("SELECT 1 FROM ts_entries WHERE reverses_id=?", (entry_id,)): return None, "That entry was already corrected; correct its replacement"
    try: h = float(hours)
    except (TypeError, ValueError): return None, "Hours must be a number"
    if not (0 <= h <= 24): return None, "Hours must be between 0 and 24"
    cid = int(code_id) if code_id else o["code_id"]
    if h > 0:
        err = code_problem(code(cid), un, o["day"])
        if err: return None, err
    sh = get_sheet(o["sheet_id"]) if o["sheet_id"] else sheet(un, o["day"])
    with conn() as k:
        rid = _insert(k, un, o["day"], o["code_id"], o["task_id"], -o["hours"], o["note"], None, o["id"], reason.strip(), un, sh["id"])
        nid = _insert(k, un, o["day"], cid, o["task_id"], h, o["note"] if note is None else note, None, None, reason.strip(), un, sh["id"]) if h > 0 else None
    event(sh["id"], "correct", un, f"entry #{entry_id} {o['hours']}h -> {h}h: {reason.strip()}", entry_id=entry_id)
    _reopen(sh, un, f"entry #{entry_id} corrected")
    audit(u, f"timesheet entry #{entry_id} corrected ({o['hours']} -> {h}h): {reason.strip()[:80]}")
    return (rid, nid), None


def certify(u, sid, password):
    from . import approvals
    sh = get_sheet(sid)
    if not sh or sh["username"] != u["username"]: return "You can only certify your own timesheet"
    if sh["status"] not in ("Open", "Reopened"): return f"This timesheet is {sh['status']}"
    rec, err = approvals.sign(u, password, "tscert", sid, "Certified", "", force=True)
    if err: return err
    with conn() as c: c.execute("UPDATE ts_sheets SET status='Certified', certified_esign_id=?, certified_ts=? WHERE id=?", (rec["id"], now(), sid))
    event(sid, "cert", u["username"], f"total {sum(e['hours'] for e in sheet_entries(sid))}h", esign_id=rec["id"])
    audit(u, f"timesheet #{sid} certified (e-sign #{rec['id']})"); return None


def can_approve(u, sh):
    if not sh or sh["username"] == u["username"]: return False
    if R.is_admin(u): return True
    if R.has_role(u, "TimeApprover") and manager_of(sh["username"]) == u["username"]: return True
    return R.has_role(u, "Finance") and not manager_of(sh["username"])   # nobody on file as supervisor: Finance approves


def approve(u, sid, password, decision="Approved", comment=""):
    from . import approvals
    sh = get_sheet(sid)
    if not sh: return "Unknown timesheet"
    if sh["username"] == u["username"]: return "Separation of duties: you can't approve your own timesheet"
    if not can_approve(u, sh): return f"Only the employee's supervisor ({R.label('TimeApprover')}) approves this timesheet"
    if sh["status"] != "Certified": return "The employee has to certify the timesheet first"
    if decision not in ("Approved", "Rejected"): return "Decision must be Approved or Rejected"
    if decision == "Rejected" and not (comment or "").strip(): return "A rejection needs a comment"
    rec, err = approvals.sign(u, password, "tsapprove", sid, decision, comment, force=True)
    if err: return err
    with conn() as c:
        if decision == "Approved": c.execute("UPDATE ts_sheets SET status='Approved', approved_esign_id=?, approver=?, approved_ts=? WHERE id=?", (rec["id"], u["username"], now(), sid))
        else: c.execute("UPDATE ts_sheets SET status='Reopened', approver=? WHERE id=?", (u["username"], sid))
    event(sid, "approve" if decision == "Approved" else "reject", u["username"], comment, esign_id=rec["id"])
    audit(u, f"timesheet #{sid} {decision.lower()} (e-sign #{rec['id']})"); return None


# ---------------- reports ----------------
def _gate(u):
    if not R.staff(u): raise HTTPException(403, "Timekeeping is for provider staff")


def scope(u):
    """None = everyone; else the usernames whose time u may read in reports."""
    if R.is_admin(u) or R.has_role(u, "Finance"): return None
    s = {u["username"]}
    if R.has_role(u, "TimeApprover"): s |= reports_of(u["username"])
    return s


def _pm_contracts(u):
    if not R.has_role(u, "PM") or "pm_owner" not in _cols("fin_customer_contracts"): return set()
    return {r["id"] for r in _raw("SELECT id FROM fin_customer_contracts WHERE pm_owner=?", (u["username"],))}


def entries_in(u, start, end):
    rows = _raw("SELECT e.*, c.code, c.kind, c.contract_id, c.clin_id FROM ts_entries e LEFT JOIN ts_codes c ON c.id=e.code_id WHERE e.day BETWEEN ? AND ? ORDER BY e.day, e.id", (start, end))
    sc = scope(u)
    if sc is None: return rows
    pmk = _pm_contracts(u)
    return [r for r in rows if r["username"] in sc or (r["contract_id"] and r["contract_id"] in pmk)]


def _clin_label(cid):
    if not cid or not _cols("k_clins"): return f"#{cid}" if cid else ""
    r = _raw("SELECT clin FROM k_clins WHERE id=?", (cid,)); return r[0]["clin"] if r else f"#{cid}"


def _contract_label(kid):
    if not kid or not _cols("fin_customer_contracts"): return f"#{kid}" if kid else ""
    r = _raw("SELECT name FROM fin_customer_contracts WHERE id=?", (kid,)); return r[0]["name"] if r else f"#{kid}"


BY = {"code": "Charge code", "clin": "CLIN", "contract": "Contract", "person": "Person"}
def labor_distribution(u, start, end, by="code"):
    out = {}
    for r in entries_in(u, start, end):
        k = (r["code"] or "(historical, no code)") if by == "code" else _clin_label(r["clin_id"]) or "(no CLIN)" if by == "clin" else \
            _contract_label(r["contract_id"]) or "(no contract)" if by == "contract" else r["username"]
        out[k] = round(out.get(k, 0) + (r["hours"] or 0), 2)
    return sorted(out.items())


def _months(start, end):
    s, e = _d(start), _d(end); x = s.replace(day=1); out = []
    while x <= e:
        nxt = (x.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
        out.append((max(x, s), min(nxt - dt.timedelta(days=1), e))); x = nxt
    return out


def utilization(u, start, end):
    """[(person, month, direct, available, pct)] + team rows. Available = business days x ts_hours_per_day."""
    rows = entries_in(u, start, end); hpd = hours_per_day(); out = []; team = {}
    people = sorted({r["username"] for r in rows if not r["historical"]})
    for a, b in _months(start, end):
        avail = business_days(a, b) * hpd
        for p in people:
            direct = sum(r["hours"] for r in rows if r["username"] == p and r["kind"] == "Direct" and a.isoformat() <= r["day"] <= b.isoformat())
            out.append((p, a.isoformat()[:7], round(direct, 2), avail, round(100 * direct / avail, 1) if avail else 0.0))
            for t in _teams_of(p) or {"(no team)"}:
                d0, a0 = team.get((t, a.isoformat()[:7]), (0, 0)); team[(t, a.isoformat()[:7])] = (d0 + direct, a0 + avail)
    trows = [("team: " + t, m, round(d, 2), av, round(100 * d / av, 1) if av else 0.0) for (t, m), (d, av) in sorted(team.items())]
    return out, trows


def missing_late(u, start, end, today=None):
    today = _d(today) or dt.date.today(); e = min(_d(end), today)
    sc = scope(u); late = [r for r in entries_in(u, start, end) if r["late_reason"]]
    staff = set()
    if _cols("people"): staff = {r["username"] for r in _raw("SELECT username FROM people WHERE username IS NOT NULL AND COALESCE(status, 'Active')='Active'")}
    staff |= {r["username"] for r in _raw("SELECT DISTINCT username FROM ts_sheets")}
    if sc is not None: staff &= sc
    days = [d for d in (_d(start) + dt.timedelta(days=i) for i in range(max(0, (e - _d(start)).days + 1))) if d.weekday() < 5]
    have = {(r["username"], r["day"]) for r in _raw("SELECT username, day FROM ts_entries WHERE day BETWEEN ? AND ? GROUP BY username, day HAVING SUM(hours) > 0", (start, end))}
    missing = [(p, d.isoformat()) for p in sorted(staff) for d in days if (p, d.isoformat()) not in have]
    uncert = [s for s in _raw("SELECT * FROM ts_sheets WHERE period_end < ? AND period_end >= ? AND status IN ('Open', 'Reopened') ORDER BY period_start", (today.isoformat(), start))
              if sc is None or s["username"] in sc]
    return missing, late, uncert


def corrections(u, start, end):
    if not (R.is_admin(u) or R.has_role(u, "Finance") or "Auditor" in R.groups(u)): sc = scope(u)
    else: sc = None
    rows = _raw("SELECT e.*, c.code FROM ts_entries e LEFT JOIN ts_codes c ON c.id=e.code_id WHERE e.reason IS NOT NULL AND e.day BETWEEN ? AND ? ORDER BY e.id", (start, end))
    return [r for r in rows if sc is None or r["username"] in sc]


# ---------------- pages ----------------
def _render(request, u, title, sections, msg="", tabs=None, cards=None, subtitle=""):
    return render(request, "ent_page.html", u, title=title, sections=sections, msg=msg, tabs=tabs or [], cards=cards or [], subtitle=subtitle, beta=True)


def _top(u, here):
    t = [("/time", "My timesheet")]
    if R.is_admin(u) or R.has_role(u, "TimeApprover", "Finance"): t.append(("/time/approve", "Approvals"))
    t.append(("/time/reports", "Reports"))
    if R.is_admin(u) or R.has_role(u, "Finance"): t.append(("/time/codes", "Charge codes"))
    return [(h, l, h == here) for h, l in t]


DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
@router.get("/time", response_class=HTMLResponse)
def my_time(request: Request, day: str = "", msg: str = "", u=Depends(user)):
    _gate(u); un = u["username"]; d = _d(day) or dt.date.today(); ps, pe = period_for(d)
    sh = sheet(un, d.isoformat(), create=False)
    live = live_entries(sh["id"]) if sh else []
    allrows = sheet_entries(sh["id"]) if sh else []
    days = [ps + dt.timedelta(days=i) for i in range((pe - ps).days + 1)]
    grid = {}
    for e in live: grid.setdefault(e["code"] or "?", {}).setdefault(e["day"], 0); grid[e["code"] or "?"][e["day"]] += e["hours"]
    cols = ["Code"] + [x.strftime("%a %m-%d") for x in days] + ["Total"]
    rows = [[c] + [round(v.get(x.isoformat(), 0), 2) or "" for x in days] + [round(sum(v.values()), 2)] for c, v in sorted(grid.items())]
    tot = round(sum(e["hours"] for e in live), 2)
    today = dt.date.today()
    miss = [x.isoformat() for x in days if x.weekday() < 5 and x <= today and not any(e["day"] == x.isoformat() for e in live)]
    codes = codes_for(un, d.isoformat())
    prev = sheet(un, (ps - dt.timedelta(days=1)).isoformat(), create=False)
    last = list(dict.fromkeys(e["code_id"] for e in (live_entries(prev["id"]) if prev else []) if e["code_id"]))
    order = [c for c in codes if c["id"] in last] + [c for c in codes if c["id"] not in last]
    opts = [{"value": str(c["id"]), "label": f"{c['code']} ({c['kind']})"} for c in order]
    week = [x for x in days][:7]
    def grid_form(code_id=None, title="Add time"):
        f = [{"name": "code_id", "label": "Charge code", "type": "select", "options": opts, "value": str(code_id or (opts[0]["value"] if opts else ""))},
             {"name": "start", "type": "hidden", "value": week[0].isoformat()}]
        f += [{"name": f"h{i}", "label": x.strftime("%a %m-%d"), "type": "number", "size": 3} for i, x in enumerate(week)]
        f += [{"name": "note", "label": "Note", "size": 18}, {"name": "late_reason", "label": "Late reason (if late)", "size": 18}]
        return {"action": "/time/entry", "title": title, "button": "Save", "fields": f}
    forms = [grid_form(cid, "Last period's code") for cid in last[:6]] or [grid_form()]
    if last: forms.append(grid_form(None, "Another code"))
    detail = [[e["id"], e["day"], e["code"] or "(historical)", e["hours"], e["note"] or "", e["late_reason"] or "", e["reason"] or "",
               f"reverses #{e['reverses_id']}" if e["reverses_id"] else "", e["entered_ts"]] for e in allrows]
    secs = [{"h": f"Period {ps.isoformat()} to {pe.isoformat()}" + (f" - {sh['status']}" if sh else " - no entries yet"),
             "note": "Record every hour worked (direct and indirect) daily. Corrections keep the original and need a reason.",
             "table": {"cols": cols, "rows": rows, "empty": {"title": "You have no time entries in this period.", "why": "Log hours against your charge codes so your timesheet can be approved."}}, "forms": forms if opts else []},
            {"h": "Entry history (append-only)", "table": {"cols": ["#", "Day", "Code", "Hours", "Note", "Late reason", "Correction reason", "Link", "Entered"], "rows": detail,
             "empty": "No entries."}, "forms": [{"action": "/time/correct", "title": "Correct an entry", "button": "Correct", "secondary": True, "fields": [
                 {"name": "entry_id", "label": "Entry #", "size": 5, "required": True}, {"name": "hours", "label": "Correct hours (0 = remove)", "type": "number", "size": 4, "required": True},
                 {"name": "code_id", "label": "Code (optional)", "type": "select", "options": [{"value": "", "label": "(same)"}] + opts},
                 {"name": "reason", "label": "Reason", "size": 30, "required": True}]}]}]
    if sh and sh["status"] in ("Open", "Reopened") and live:
        secs.append({"h": "Certify", "note": "E-signature: re-enter your password.", "forms": [{"action": f"/time/{sh['id']}/certify", "title": "Certify this timesheet", "button": "Certify",
                     "fields": [{"name": "password", "label": "Password", "type": "password", "required": True}]}]})
    nav = [{"href": f"/time?day={(ps - dt.timedelta(days=1)).isoformat()}", "text": "Previous period"}, {"href": f"/time?day={(pe + dt.timedelta(days=1)).isoformat()}", "text": "Next period"}]
    secs.append({"h": "Other periods", "table": {"cols": ["Go to"], "rows": [[n] for n in nav]}})
    if not opts: msg = msg or "No charge codes are open to you for this period. Finance sets them up under Charge codes."
    return _render(request, u, "Timesheet", secs, msg, _top(u, "/time"), [{"label": "Hours this period", "value": tot},
                   {"label": "Missing weekdays", "value": len(miss), "tone": "yellow" if miss else "green"}, {"label": "Status", "value": sh["status"] if sh else "Open"}])


@router.post("/time/entry")
async def entry_post(request: Request, u=Depends(user)):
    _gate(u); f = await request.form()
    start = _d(f.get("start")) or period_for(dt.date.today())[0]; done, errs = 0, []
    for i in range(7):
        v = (f.get(f"h{i}") or "").strip()
        if not v: continue
        _, err = add_entry(u, (start + dt.timedelta(days=i)).isoformat(), int(f.get("code_id") or 0), v, f.get("note") or "", None, f.get("late_reason") or "")
        if err: errs.append(f"{(start + dt.timedelta(days=i)).isoformat()}: {err}")
        else: done += 1
    return go(f"/time?day={start.isoformat()}", f"Saved {done} entr{'y' if done == 1 else 'ies'}" + (". " + "; ".join(errs) if errs else ""))


@router.post("/time/correct")
def correct_post(u=Depends(user), entry_id: int = Form(...), hours: str = Form(...), reason: str = Form(""), code_id: str = Form("")):
    _gate(u); res, err = correct_entry(u, entry_id, hours, reason, int(code_id) if code_id.strip().isdigit() else None)
    o = _raw("SELECT day FROM ts_entries WHERE id=?", (entry_id,))
    return go(f"/time?day={o[0]['day'] if o else ''}", err or "Corrected: the original stays in the history")


@router.post("/time/{sid:int}/certify")
def certify_post(sid: int, u=Depends(user), password: str = Form("")):
    _gate(u); err = certify(u, sid, password); sh = get_sheet(sid)
    return go(f"/time?day={sh['period_start'] if sh else ''}", err or "Timesheet certified (e-signed)")


@router.get("/time/approve", response_class=HTMLResponse)
def approve_page(request: Request, msg: str = "", u=Depends(user)):
    _gate(u)
    if not (R.is_admin(u) or R.has_role(u, "TimeApprover", "Finance")): raise HTTPException(403, f"Needs the {R.label('TimeApprover')} role")
    shs = [s for s in _raw("SELECT * FROM ts_sheets WHERE status='Certified' ORDER BY period_start, username") if can_approve(u, s)]
    secs = []
    for s in shs:
        live = live_entries(s["id"])
        secs.append({"h": f"{s['username']}: {s['period_start']} to {s['period_end']}", "note": f"{round(sum(e['hours'] for e in live), 2)} h; certified {s['certified_ts'] or ''}",
                     "table": {"cols": ["Day", "Code", "Kind", "Hours", "Note", "Late reason"], "rows": [[e["day"], e["code"] or "", e["kind"] or "", e["hours"], e["note"] or "", e["late_reason"] or ""] for e in live]},
                     "forms": [{"action": f"/time/{s['id']}/approve", "title": "Decision (e-signature)", "button": "Sign", "fields": [
                         {"name": "decision", "label": "Decision", "type": "select", "options": ["Approved", "Rejected"], "value": "Approved"},
                         {"name": "comment", "label": "Comment (required to reject)", "size": 30}, {"name": "password", "label": "Password", "type": "password", "required": True}]}]})
    if not secs: secs = [{"h": "Nothing waiting", "note": "Certified timesheets from your direct reports show here."}]
    return _render(request, u, "Timesheet approvals", secs, msg, _top(u, "/time/approve"), [{"label": "Waiting", "value": len(shs), "tone": "yellow" if shs else "green"}])


@router.post("/time/{sid:int}/approve")
def approve_post(sid: int, u=Depends(user), decision: str = Form("Approved"), comment: str = Form(""), password: str = Form("")):
    _gate(u); err = approve(u, sid, password, decision, comment)
    return go("/time/approve", err or f"Timesheet {decision.lower()} (e-signed)")


def _range(start, end):
    t = dt.date.today(); s = _d(start) or t.replace(day=1); e = _d(end) or t
    return s.isoformat(), e.isoformat()


def report_rows(u, report, start, end, by="code"):
    if report == "utilization":
        p, t = utilization(u, start, end)
        return ["Person / team", "Month", "Direct hours", "Available hours", "Utilization %"], [list(r) for r in p + t]
    if report == "missing":
        m, late, unc = missing_late(u, start, end)
        return ["Kind", "Person", "Day / period", "Detail"], ([["Missing day", p, d, ""] for p, d in m] + [["Late entry", r["username"], r["day"], r["late_reason"]] for r in late] +
                                                             [["Not certified", s["username"], f"{s['period_start']} to {s['period_end']}", s["status"]] for s in unc])
    if report == "corrections":
        return ["Row", "Person", "Day", "Code", "Hours", "Reverses", "Reason", "Who", "Entered"], [[r["id"], r["username"], r["day"], r["code"] or "", r["hours"],
                                                                                                r["reverses_id"] or "", r["reason"], r["who"], r["entered_ts"]] for r in corrections(u, start, end)]
    return [BY.get(by, "Charge code"), "Hours"], [list(r) for r in labor_distribution(u, start, end, by if by in BY else "code")]


REPORTS = [("distribution", "Labor distribution"), ("utilization", "Utilization"), ("missing", "Missing and late"), ("corrections", "Corrections log")]
@router.get("/time/reports", response_class=HTMLResponse)
def reports(request: Request, report: str = "distribution", start: str = "", end: str = "", by: str = "code", msg: str = "", u=Depends(user)):
    _gate(u); start, end = _range(start, end); report = report if report in dict(REPORTS) else "distribution"
    cols, rows = report_rows(u, report, start, end, by)
    base = f"start={start}&end={end}&by={by}"
    links = [[{"href": f"/time/reports?report={k}&{base}", "text": v + (" (shown)" if k == report else "")}] for k, v in REPORTS]
    links += [[{"href": f"/time/reports/export?report={report}&{base}&fmt=csv", "text": "Download CSV"}], [{"href": f"/time/reports/export?report={report}&{base}&fmt=xlsx", "text": "Download XLSX"}]]
    secs = [{"h": dict(REPORTS)[report], "note": f"{start} to {end}. Hours only; rates are not shown here." + (" Utilization = direct hours / (business days x hours per day)." if report == "utilization" else ""),
             "table": {"cols": cols, "rows": rows, "empty": "Nothing in this range."},
             "forms": [{"action": "/time/reports", "title": "Range", "button": "Show", "secondary": True, "fields": [
                 {"name": "report", "type": "hidden", "value": report}, {"name": "start", "label": "From", "type": "date", "value": start}, {"name": "end", "label": "To", "type": "date", "value": end},
                 {"name": "by", "label": "Group by", "type": "select", "options": [{"value": k, "label": v} for k, v in BY.items()], "value": by}]}]},
            {"h": "Reports and downloads", "table": {"cols": ["Link"], "rows": links}}]
    return _render(request, u, "Timekeeping reports", secs, msg, _top(u, "/time/reports"))


@router.get("/time/reports/export")
def export(report: str = "distribution", start: str = "", end: str = "", by: str = "code", fmt: str = "csv", u=Depends(user)):
    _gate(u); start, end = _range(start, end); cols, rows = report_rows(u, report, start, end, by)
    name = f"time-{report}-{start}-{end}"
    audit(u, f"timekeeping report {report} {start}..{end} exported ({fmt})")
    def cell(v):
        s = "" if v is None else v
        return "'" + s if isinstance(s, str) and s[:1] in ("=", "+", "-", "@") else s   # spreadsheet formula injection guard
    if fmt == "xlsx":
        from openpyxl import Workbook
        wb = Workbook(); ws = wb.active; ws.title = report[:30]; ws.append(cols)
        for r in rows: ws.append([cell(v) for v in r])
        b = io.BytesIO(); wb.save(b)
        return Response(b.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f'attachment; filename="{name}.xlsx"'})
    s = io.StringIO(); w = csv.writer(s); w.writerow(cols)
    for r in rows: w.writerow([cell(v) for v in r])
    return Response(s.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


@router.get("/time/codes", response_class=HTMLResponse)
def codes_page(request: Request, msg: str = "", u=Depends(user)):
    _gate(u)
    if not (R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(403, "Charge code timekeeping settings are for Finance")
    rows = [[c["id"], c["code"], c["description"] or "", c["kind"], c["contract_id"] or "", _clin_label(c["clin_id"]), c["valid_from"] or "", c["valid_to"] or "", c["allowed"], "yes" if c["billable"] else "no", c["status"] or ""]
            for c in _raw("SELECT * FROM ts_codes ORDER BY code")]
    f = [{"name": "code_id", "label": "Code # (blank = new internal code)", "size": 5}, {"name": "code", "label": "Code (new)", "size": 10}, {"name": "description", "label": "Description", "size": 18},
         {"name": "kind", "label": "Kind", "type": "select", "options": CODE_KINDS, "value": "Direct"}, {"name": "contract_id", "label": "Contract id", "size": 4}, {"name": "clin_id", "label": "CLIN id", "size": 4},
         {"name": "valid_from", "label": "Valid from", "type": "date"}, {"name": "valid_to", "label": "Valid to", "type": "date"},
         {"name": "allowed", "label": "Allow-list (usernames or team:Name, comma separated; blank = everyone)", "size": 30}, {"name": "billable", "label": "Billable", "type": "checkbox", "value": "1"}]
    secs = [{"h": "Charge codes for timekeeping", "note": "Customer charge codes come from the customer directory; internal codes (overhead, G&A, B&P, IR&D, leave) are added here.",
             "table": {"cols": ["#", "Code", "Description", "Kind", "Contract", "CLIN", "Valid from", "Valid to", "Allow-list", "Billable", "Status"], "rows": rows, "empty": "No charge codes yet."},
             "forms": [{"action": "/time/codes", "title": "Set timekeeping fields", "button": "Save", "fields": f}]}]
    return _render(request, u, "Charge codes", secs, msg, _top(u, "/time/codes"))


def set_code(u, code_id=None, code_txt="", description="", kind="Direct", contract_id=None, clin_id=None, valid_from="", valid_to="", allowed="", billable=True):
    if kind not in CODE_KINDS: raise HTTPException(400, "Unknown kind")
    al = json.dumps([x.strip() for x in (allowed or "").split(",") if x.strip()])
    vals = (kind, contract_id, clin_id, (valid_from or None), (valid_to or None), al, 1 if billable else 0)
    with conn() as c:
        if code_id:
            if not c.execute("SELECT 1 FROM charge_codes WHERE id=?", (code_id,)).fetchone(): raise HTTPException(404, "Unknown charge code")
            c.execute("UPDATE charge_codes SET kind=?, contract_id=?, clin_id=?, valid_from=?, valid_to=?, allowed=?, billable=? WHERE id=?", vals + (code_id,))
        else:
            if not (code_txt or "").strip(): raise HTTPException(400, "A new code needs a code")
            code_id = c.execute("INSERT INTO charge_codes(org_id, code, description, status, ts, kind, contract_id, clin_id, valid_from, valid_to, allowed, billable) VALUES(0,?,?, 'active',?,?,?,?,?,?,?,?)",
                                (code_txt.strip()[:40], (description or "")[:200], now()) + vals).lastrowid
    audit(u, f"charge code #{code_id} timekeeping fields set ({kind})"); return code_id


@router.post("/time/codes")
def codes_post(u=Depends(user), code_id: str = Form(""), code: str = Form(""), description: str = Form(""), kind: str = Form("Direct"), contract_id: str = Form(""), clin_id: str = Form(""),
               valid_from: str = Form(""), valid_to: str = Form(""), allowed: str = Form(""), billable: str = Form("")):
    _gate(u)
    if not (R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(403, "Charge code timekeeping settings are for Finance")
    n = lambda s: int(s) if s.strip().isdigit() else None
    cid = set_code(u, n(code_id), code, description, kind, n(contract_id), n(clin_id), (_d(valid_from) or "") and _d(valid_from).isoformat(), (_d(valid_to) or "") and _d(valid_to).isoformat(), allowed, bool(billable))
    return go("/time/codes", f"Saved charge code #{cid}")


# ── Pillar 164: Timekeeping Certification & DCAA Floor-Check Integrity ──────
def audit_timekeeping_approval_integrity() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        sheets = _q("SELECT id, username, period_start, period_end, status, certified_esign_id, approved_esign_id, approver FROM ts_sheets")
    except Exception:
        sheets = []
    try:
        entries = _q("SELECT id, sheet_id, username, day, hours, entered_ts, late_reason FROM ts_entries")
    except Exception:
        entries = []

    approved_unsigned = [
        s for s in sheets
        if str(s.get("status") or "").strip().lower() == "approved"
        and (not s.get("approved_esign_id") or not str(s.get("approver") or "").strip())
    ]
    overdue_unapproved = [
        s for s in sheets
        if str(s.get("period_end") or "") and str(s.get("period_end"))[:10] < today
        and str(s.get("status") or "Open").strip().lower() not in ("approved", "locked", "exported")
    ]
    anomalous_hours = [e for e in entries if float(e.get("hours") or 0.0) <= 0.0 or float(e.get("hours") or 0.0) > 24.0]
    late_no_reason = [
        e for e in entries
        if str(e.get("day") or "") and str(e.get("entered_ts") or "")
        and str(e.get("entered_ts"))[:10] > str(e.get("day"))[:10]
        and not str(e.get("late_reason") or "").strip()
    ]

    if approved_unsigned:
        findings.append({
            "id": "TIME-001", "severity": "critical",
            "title": f"{len(approved_unsigned)} approved timesheets lack supervisor e-signature or approver identity",
            "detail": f"Sheets: {', '.join(str(s.get('username')) + ':' + str(s.get('period_end')) for s in approved_unsigned[:5])}",
            "recommendation": "Enforce cryptographic supervisor e-signature (approved_esign_id) on every approved timesheet per DCAA.",
        })
    if overdue_unapproved:
        findings.append({
            "id": "TIME-002", "severity": "high",
            "title": f"{len(overdue_unapproved)} past-period timesheets remain unapproved",
            "detail": f"Users: {', '.join(str(s.get('username')) for s in overdue_unapproved[:5])}",
            "recommendation": "Complete employee certification and supervisor approval immediately after period close.",
        })
    if anomalous_hours:
        findings.append({
            "id": "TIME-003", "severity": "high",
            "title": f"{len(anomalous_hours)} time entries have non-positive or >24h daily hours",
            "detail": f"Entry IDs: {', '.join(str(e.get('id')) for e in anomalous_hours[:5])}",
            "recommendation": "Correct or reverse invalid time entries with documented audit trail.",
        })
    if late_no_reason:
        findings.append({
            "id": "TIME-004", "severity": "medium",
            "title": f"{len(late_no_reason)} late-entered time records lack a documented late_reason",
            "detail": "DCAA floor-check compliance requires contemporaneous daily recording or a stated late reason.",
            "recommendation": "Require late_reason on any time entry recorded after the work date.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "timekeeping_approval_integrity",
        "title": "Timekeeping Certification & DCAA Floor-Check Integrity",
        "framework": "DCAA CAM 5-900 / FAR 31.201-2 / SOX ITGC",
        "score": score, "grade": grade,
        "summary": {
            "sheets_total": len(sheets),
            "approved_unsigned": len(approved_unsigned),
            "overdue_unapproved": len(overdue_unapproved),
            "anomalous_hours_entries": len(anomalous_hours),
            "late_entries_missing_reason": len(late_no_reason),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_timekeeping_approval_md(res: dict) -> str:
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
        lines.append("- None. Timekeeping approvals and DCAA floor-check hygiene are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/timekeeping-approval-integrity-audit")
def api_timekeeping_approval_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_timekeeping_approval_integrity()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_timekeeping_approval_md(res), media_type="text/markdown")
    return JSONResponse(res)
