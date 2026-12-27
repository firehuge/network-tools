"""Milestone reminders: one generic engine for asset end of life, certificate, contract and license renewal dates.

Every tracked date gets notices at fixed milestones before it (default 365, 270, 180, 120, 90, 60 and 30 days; weekly at
23, 16 and 9 days; daily for the last 7 days and on the day), then a daily (or weekly, or no) notice after it has passed.
Administrators edit the schedule per kind on /reminders.

Design (auditability, NIST SP 800-53 AU-2/AU-3/AU-12; ITIL / ISO/IEC 20000-1 event and service-continuity practice):
  * Only the most recent milestone crossed is recorded, so an item added late (e.g. 200 days out) gets one "270" notice,
    never a flood of the missed ones.
  * ms_notices has UNIQUE(kind, obj_id, due_date, milestone): a milestone is recorded once, whatever the number of ticks,
    restarts or worker processes. Changing a due date (renewal) starts a fresh series and supersedes pending notices.
  * Notices are non-urgent: they are never sent one by one. Once a day (at or after the digest hour) each owner org gets ONE
    digest alert listing its new notices. The digest row is claimed first (UNIQUE per org and day), then the alert is raised,
    then the row is marked sent; a claim left behind by a crash is reconciled against the alerts table before anything is
    re-raised, so a digest is raised at most once.
  * Every schedule change, manual run and digest is written to the audit log.
  * Tenancy: ms_notices / ms_digests carry org_id and are in tenancy.ORG_TABLES, so pages only show the caller's orgs.
"""
from __future__ import annotations
import datetime as dt, json, logging, time
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go

log = logging.getLogger("mmit.milestones")
router = APIRouter()
ROLES = ("Network", "ISSO", "Server", "Finance", "Auditor", "PM")

DEFAULT_OFFSETS = [365, 270, 180, 120, 90, 60, 30, 23, 16, 9, 7, 6, 5, 4, 3, 2, 1, 0]
AFTER_MODES = ("daily", "weekly", "off")
# kind -> (label, default enabled). Certificates default off: the certificate monitor already raises (and auto-resolves) tiered
# expiry alerts; turn the schedule on to also list certificates in the daily digest.
KINDS = {
    "cert": ("Certificates", 0),
    "contract": ("Contracts (renewal)", 1),
    "eol": ("End of life (assets)", 1),
    "license": ("License entitlements", 1),
    "teaming": ("Teaming agreements & NDAs", 1),
}
MAX_OFFSET, MAX_POINTS = 3650, 60
RANK = {"info": 0, "warning": 1, "high": 2}

SCHEMA = """
CREATE TABLE IF NOT EXISTS ms_schedules(kind TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, offsets TEXT NOT NULL,
  after_mode TEXT NOT NULL DEFAULT 'daily', updated_by TEXT, updated_ts TEXT);
CREATE TABLE IF NOT EXISTS ms_notices(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, obj_id INTEGER NOT NULL, org_id INTEGER,
  due_date TEXT NOT NULL, milestone TEXT NOT NULL, days_left INTEGER, label TEXT, level TEXT, state TEXT NOT NULL DEFAULT 'pending',
  digest_id INTEGER, created_ts TEXT, UNIQUE(kind, obj_id, due_date, milestone));
CREATE INDEX IF NOT EXISTS ms_notices_state ON ms_notices(state, org_id);
CREATE TABLE IF NOT EXISTS ms_digests(id INTEGER PRIMARY KEY, org_id INTEGER, day TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'claimed',
  items INTEGER DEFAULT 0, alert_id INTEGER, severity TEXT, created_ts TEXT, sent_ts TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ms_digests_org_day ON ms_digests(IFNULL(org_id, 0), day);
"""


def migrate():
    """Idempotent: seed one default schedule row per kind (existing admin edits are never overwritten)."""
    with conn() as c:
        for k, (_lbl, en) in KINDS.items():
            c.execute("INSERT OR IGNORE INTO ms_schedules(kind, enabled, offsets, after_mode, updated_by, updated_ts) VALUES(?,?,?,?,?,?)",
                      (k, en, json.dumps(DEFAULT_OFFSETS), "daily", "system", now()))
        c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES('ms_digest_hour', '7')")


# ---------------- schedule ----------------
def schedules():
    out = {}
    try: rows = {r["kind"]: r for r in _raw("SELECT * FROM ms_schedules")}
    except Exception: rows = {}
    for k, (lbl, en) in KINDS.items():
        r = rows.get(k) or {}
        try: offs = sorted({int(x) for x in json.loads(r.get("offsets") or "[]")}, reverse=True) or list(DEFAULT_OFFSETS)
        except Exception: offs = list(DEFAULT_OFFSETS)
        out[k] = {"kind": k, "label": lbl, "enabled": bool(r.get("enabled", en)), "offsets": offs,
                  "after_mode": r.get("after_mode") if r.get("after_mode") in AFTER_MODES else "daily",
                  "updated_by": r.get("updated_by"), "updated_ts": r.get("updated_ts")}
    return out


def covers(kind):
    """True when the milestone engine owns reminders for this kind (the legacy per-tick reminder for it then stays quiet)."""
    try:
        r = _raw("SELECT enabled FROM ms_schedules WHERE kind=?", (kind,))
        return bool(r and r[0]["enabled"])
    except Exception:
        return False


def parse_offsets(text):
    """'365, 270 180' -> sorted unique list (descending). Raises ValueError with a readable reason."""
    vals = []
    for tok in str(text or "").replace(";", ",").replace(" ", ",").split(","):
        tok = tok.strip()
        if not tok: continue
        if not tok.isdigit(): raise ValueError(f"'{tok[:20]}' is not a whole number of days")
        n = int(tok)
        if n > MAX_OFFSET: raise ValueError(f"{n} is more than {MAX_OFFSET} days")
        vals.append(n)
    vals = sorted(set(vals), reverse=True)
    if not vals: raise ValueError("enter at least one day count")
    if len(vals) > MAX_POINTS: raise ValueError(f"at most {MAX_POINTS} reminder points")
    return vals


def digest_hour():
    try:
        r = _raw("SELECT v FROM settings WHERE k='ms_digest_hour'")
        h = int(r[0]["v"]) if r else 7
        return h if 0 <= h <= 23 else 7
    except Exception:
        return 7


# ---------------- milestone maths (pure) ----------------
def milestone_for(days_left, offsets, after_mode="daily", today=None):
    """The milestone crossed most recently, or None. days_left < 0 = past due (after_mode decides)."""
    if days_left is None: return None
    if days_left < 0:
        if after_mode == "daily": return f"after:{(today or dt.date.today()).isoformat()}"
        if after_mode == "weekly": return f"after:w{(-days_left - 1) // 7}"
        return None
    cands = [o for o in offsets if o >= days_left]
    return str(min(cands)) if cands else None


def level_for(days_left):
    if days_left is None: return "info"
    if days_left <= 7: return "high"
    if days_left <= 90: return "warning"
    return "info"


def _day(s):
    s = str(s or "").strip()[:10]
    try: return dt.date.fromisoformat(s)
    except ValueError: return None


# ---------------- sources (unscoped: background job; results carry their owner org) ----------------
def _raw(sql, args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _cols(t):
    try: return {r["name"] for r in _raw(f"PRAGMA table_info({t})")}
    except Exception: return set()


# Enterprise business modules register extra reminder kinds at import time: KINDS[kind] = (label, default enabled) and
# SOURCES[kind] = fn() -> [(obj_id, org_id, due_date(date), label)].
SOURCES = {}

def source_items(kind):
    """-> [(obj_id, org_id, due_date(date), label)]"""
    if kind in SOURCES:
        try: return list(SOURCES[kind]())
        except Exception: log.exception("milestone source %s", kind); return []
    out = []
    if kind == "eol":
        from .lifecycle import overall_eol
        cols = _cols("assets")
        if not cols: return out
        for a in _raw("SELECT * FROM assets WHERE COALESCE(demo,0)=0"):
            if str(a.get("status") or "").lower() in ("retired", "disposed", "decommissioned"): continue
            d = _day(overall_eol(a) or a.get("eol_date"))
            if d: out.append((a["id"], a.get("org_id"), d, f"End of life: {a.get('name') or 'asset ' + str(a['id'])} ({' '.join(x for x in (a.get('vendor'), a.get('model')) if x) or 'unknown model'})"))
    elif kind == "contract":
        cols = _cols("contracts")
        if not cols: return out
        for c in _raw("SELECT * FROM contracts WHERE renewal_date IS NOT NULL AND renewal_date!='' AND COALESCE(demo,0)=0"):
            d = _day(c.get("renewal_date"))
            if d: out.append((c["id"], c.get("org_id"), d, f"Contract renewal: {c.get('kind') or 'contract'} '{c.get('name')}' ({c.get('vendor') or 'no vendor'})"))
    elif kind == "cert":
        cols = _cols("certs")
        if not cols: return out
        if "mon_quiet" in cols:
            cert_rows = _raw("SELECT id, name, subject, host, not_after, org_id FROM certs WHERE COALESCE(mon_quiet,0)=0 AND not_after IS NOT NULL AND not_after!=''")
        else:
            cert_rows = _raw("SELECT id, name, subject, host, not_after, org_id FROM certs WHERE not_after IS NOT NULL AND not_after!=''")
        for c in cert_rows:
            d = _day(c.get("not_after"))
            if d: out.append((c["id"], c.get("org_id"), d, f"Certificate expiry: {c.get('name') or c.get('subject') or 'certificate'}" + (f" on {c['host']}" if c.get("host") else "")))
    elif kind == "license":
        cols = _cols("sam_entitlements")
        if not cols: return out
        if "org_id" in cols:
            ent_rows = _raw("SELECT e.id, e.end_date, e.po, e.qty, e.org_id AS org_id, p.name FROM sam_entitlements e LEFT JOIN sam_products p ON p.id=e.product_id "
                            "WHERE e.end_date IS NOT NULL AND e.end_date!=''")
        else:
            ent_rows = _raw("SELECT e.id, e.end_date, e.po, e.qty, NULL AS org_id, p.name FROM sam_entitlements e LEFT JOIN sam_products p ON p.id=e.product_id "
                            "WHERE e.end_date IS NOT NULL AND e.end_date!=''")
        for e in ent_rows:
            d = _day(e.get("end_date"))
            if d: out.append((e["id"], e.get("org_id"), d, f"License entitlement: {e.get('name') or 'product'} (PO {e.get('po') or '-'}, qty {e.get('qty') or 0})"))
    elif kind == "teaming":
        cols = _cols("teaming")
        if not cols: return out
        for t in _raw("SELECT id, org_id, partner_name, kind, expires, status FROM teaming WHERE expires IS NOT NULL AND expires!='' AND status IN ('Active', 'Draft')"):
            d = _day(t.get("expires"))
            if d: out.append((t["id"], t.get("org_id"), d, f"Teaming expiry: {t.get('kind') or 'Agreement'} with {t.get('partner_name') or 'partner'}"))
    return out


# ---------------- engine ----------------
def collect(today=None):
    """Record the current milestone for every tracked item. Idempotent (UNIQUE + INSERT OR IGNORE). -> new notice count."""
    today = today or dt.date.today()
    sch = schedules(); new = 0; stamp = now()
    for kind, s in sch.items():
        if not s["enabled"]:
            with conn() as c: c.execute("UPDATE ms_notices SET state='superseded' WHERE kind=? AND state='pending'", (kind,))
            continue
        current = set()
        rows = []
        for obj_id, org_id, due, label in source_items(kind):
            current.add((obj_id, due.isoformat()))
            dl = (due - today).days
            m = milestone_for(dl, s["offsets"], s["after_mode"], today)
            if m is None: continue
            if dl < 0: text = f"{label} was due {due.isoformat()} ({-dl} day{'s' if dl != -1 else ''} ago)"
            elif dl == 0: text = f"{label} is due today ({due.isoformat()})"
            else: text = f"{label} is due {due.isoformat()} ({dl} day{'s' if dl != 1 else ''} left)"
            rows.append((kind, obj_id, org_id, due.isoformat(), m, dl, text, level_for(dl), stamp))
        with conn() as c:
            for r in rows:
                new += c.execute("INSERT OR IGNORE INTO ms_notices(kind, obj_id, org_id, due_date, milestone, days_left, label, level, created_ts) "
                                 "VALUES(?,?,?,?,?,?,?,?,?)", r).rowcount
            # due date changed (renewed / re-dated) or item removed: pending notices for the old date are no longer true
            for p in c.execute("SELECT id, obj_id, due_date FROM ms_notices WHERE kind=? AND state='pending'", (kind,)).fetchall():
                if (p["obj_id"], p["due_date"]) not in current:
                    c.execute("UPDATE ms_notices SET state='superseded' WHERE id=?", (p["id"],))
    return new


def _digest_text(did, day, items, more):
    head = f"Reminder digest #{did} for {day}: {len(items) + more} renewal / end-of-life notice(s)"
    over = sum(1 for i in items if (i["days_left"] or 0) < 0); wk = sum(1 for i in items if 0 <= (i["days_left"] or 0) <= 7)
    parts = [p for p in (f"{over} past due" if over else "", f"{wk} due within 7 days" if wk else "") if p]
    lines = [head + (" (" + ", ".join(parts) + ")" if parts else "") + "."]
    for i in items: lines.append("- " + (i["label"] or ""))
    if more: lines.append(f"- ... and {more} more on the Reminders page (/reminders).")
    return "\n".join(lines)


def _raise_digest(did, fire=None):
    """Raise the alert for a claimed digest exactly once."""
    from .. import alerts
    fire = fire or alerts.fire
    d = _raw("SELECT * FROM ms_digests WHERE id=?", (did,))
    if not d or d[0]["state"] != "claimed": return None
    d = d[0]
    items = _raw("SELECT * FROM ms_notices WHERE digest_id=? ORDER BY days_left, kind, label", (did,))
    if not items:
        with conn() as c: c.execute("UPDATE ms_digests SET state='empty', sent_ts=? WHERE id=?", (now(), did))
        return None
    sev = max((i["level"] or "info" for i in items), key=lambda x: RANK.get(x, 0))
    shown, more = items[:50], max(0, len(items) - 50)
    msg = _digest_text(did, d["day"], shown, more)
    fire("REMINDER_DIGEST", sev, msg, org_id=d["org_id"])
    a = _raw("SELECT id FROM alerts WHERE kind='REMINDER_DIGEST' AND message LIKE ? ORDER BY id DESC LIMIT 1", (f"Reminder digest #{did} for %",))
    kinds = sorted({KINDS.get(i["kind"], (i["kind"],))[0] for i in items})
    with conn() as c:
        c.execute("UPDATE ms_digests SET state='sent', sent_ts=?, items=?, severity=?, alert_id=? WHERE id=?", (now(), len(items), sev, a[0]["id"] if a else None, did))
        c.execute("INSERT INTO audit(ts, who, action) VALUES(?,?,?)", (now(), "system",
                  f"Reminder digest #{did} raised for org {d['org_id'] if d['org_id'] is not None else 'platform'} ({d['day']}): {len(items)} notice(s), severity {sev}, kinds: {', '.join(kinds)}"))
    return did


def reconcile(stale_seconds=120):
    """Claims left 'claimed' by a crash: if the alert exists, just mark sent; otherwise raise it now."""
    cut = (dt.datetime.now() - dt.timedelta(seconds=stale_seconds)).replace(microsecond=0).isoformat(sep=" ")
    for d in _raw("SELECT id FROM ms_digests WHERE state='claimed' AND created_ts < ?", (cut,)):
        a = _raw("SELECT id FROM alerts WHERE kind='REMINDER_DIGEST' AND message LIKE ? LIMIT 1", (f"Reminder digest #{d['id']} for %",))
        if a:
            n = _raw("SELECT COUNT(*) n FROM ms_notices WHERE digest_id=?", (d["id"],))[0]["n"]
            with conn() as c: c.execute("UPDATE ms_digests SET state='sent', sent_ts=?, alert_id=?, items=? WHERE id=? AND state='claimed'", (now(), a[0]["id"], n, d["id"]))
        else:
            _raise_digest(d["id"])


def send_digests(today=None, hour=None, now_dt=None, fire=None):
    """Once per org per day (at/after the digest hour): claim, attach pending notices, raise one alert. -> digests raised."""
    now_dt = now_dt or dt.datetime.now()
    today = today or now_dt.date()
    h = digest_hour() if hour is None else hour
    if now_dt.hour < h: return 0
    day = today.isoformat(); sent = 0
    orgs = _raw("SELECT DISTINCT org_id FROM ms_notices WHERE state='pending'")
    for o in orgs:
        oid = o["org_id"]
        with conn() as c:
            cur = c.execute("INSERT OR IGNORE INTO ms_digests(org_id, day, state, created_ts) VALUES(?,?,?,?)", (oid, day, "claimed", now()))
            if not cur.rowcount: continue   # this org already had today's digest (or another worker is raising it)
            did = cur.lastrowid
            # only the newest pending notice per item goes out (an older daily one still waiting is superseded)
            if oid is None:
                c.execute("UPDATE ms_notices SET state='superseded' WHERE state='pending' AND org_id IS NULL AND id NOT IN "
                          "(SELECT MAX(id) FROM ms_notices WHERE state='pending' AND org_id IS NULL GROUP BY kind, obj_id, due_date)")
                c.execute("UPDATE ms_notices SET state='sent', digest_id=? WHERE state='pending' AND org_id IS NULL", (did,))
            else:
                c.execute("UPDATE ms_notices SET state='superseded' WHERE state='pending' AND org_id=? AND id NOT IN "
                          "(SELECT MAX(id) FROM ms_notices WHERE state='pending' AND org_id=? GROUP BY kind, obj_id, due_date)", (oid, oid))
                c.execute("UPDATE ms_notices SET state='sent', digest_id=? WHERE state='pending' AND org_id=?", (did, oid))
        if _raise_digest(did, fire=fire): sent += 1
    return sent


def run_once(today=None, now_dt=None, hour=None, fire=None):
    reconcile()
    n = collect(today=today or (now_dt.date() if now_dt else None))
    return n, send_digests(today=today, hour=hour, now_dt=now_dt, fire=fire)


_last = {"t": 0.0}
INTERVAL = 300


def tick():
    if time.time() - _last["t"] < INTERVAL: return
    _last["t"] = time.time()
    from . import tenancy as ten
    with ten.as_org_scope(None):
        run_once()


# ---------------- pages ----------------
def _upcoming(u, limit=200, horizon=120):
    """Next reminder per tracked item within the horizon, limited to the caller's orgs (NULL-owned items: global admin only)."""
    from . import tenancy as ten
    today = dt.date.today(); sch = schedules(); rows = []
    allowed = ten.view_orgs(u)
    for kind, s in sch.items():
        if not s["enabled"]: continue
        for obj_id, org_id, due, label in source_items(kind):
            if allowed is not None and org_id not in allowed: continue
            dl = (due - today).days
            if dl > horizon: continue
            nxt = [o for o in s["offsets"] if o < dl]
            nxt_day = (due - dt.timedelta(days=max(nxt))).isoformat() if nxt else ("" if dl < 0 and s["after_mode"] == "off" else "daily after due" if dl < 0 and s["after_mode"] == "daily" else "weekly after due" if dl < 0 else due.isoformat())
            rows.append({"kind": s["label"], "label": label, "due": due.isoformat(), "days_left": dl, "level": level_for(dl), "next": nxt_day})
    rows.sort(key=lambda r: (r["days_left"], r["kind"], r["label"]))
    return rows[:limit]


@router.get("/reminders", response_class=HTMLResponse)
def reminders_page(request: Request, u=Depends(user), msg: str = ""):
    require(u, *ROLES)
    digests = q("SELECT id, org_id, day, state, items, severity, alert_id, sent_ts FROM ms_digests ORDER BY id DESC LIMIT 30")
    orgs = {o["id"]: o["name"] for o in q("SELECT id, name FROM orgs")}
    sch = sorted(schedules().values(), key=lambda s: s["label"])
    return render(request, "reminders.html", u, msg=msg, upcoming=_upcoming(u), digests=digests, orgs=orgs, schedules=sch,
                  hour=digest_hour(), after_modes=AFTER_MODES, is_admin=bool(u.get("is_platform_admin")), defaults=", ".join(map(str, DEFAULT_OFFSETS)))


def _admin(u):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")


@router.post("/reminders/schedule")
def reminders_schedule_save(u=Depends(user), kind: str = Form(...), offsets: str = Form(""), after_mode: str = Form("daily"), enabled: str = Form("0")):
    _admin(u)
    if kind not in KINDS: raise HTTPException(400, "Unknown reminder kind")
    if after_mode not in AFTER_MODES: raise HTTPException(400, "Unknown after-due mode")
    try: offs = parse_offsets(offsets)
    except ValueError as e: return go("/reminders", f"Not saved: {e}.")
    old = schedules()[kind]; en = 1 if enabled in ("1", "on") else 0
    ex("UPDATE ms_schedules SET enabled=?, offsets=?, after_mode=?, updated_by=?, updated_ts=? WHERE kind=?",
       (en, json.dumps(offs), after_mode, u["username"], now(), kind))
    audit(u, f"reminder schedule {kind} changed: enabled {int(old['enabled'])}->{en}; days {','.join(map(str, old['offsets']))} -> {','.join(map(str, offs))}; "
             f"after due {old['after_mode']}->{after_mode}")
    return go("/reminders", f"Saved the {KINDS[kind][0]} schedule.")


@router.post("/reminders/schedule/reset")
def reminders_schedule_reset(u=Depends(user), kind: str = Form(...)):
    _admin(u)
    if kind not in KINDS: raise HTTPException(400, "Unknown reminder kind")
    ex("UPDATE ms_schedules SET enabled=?, offsets=?, after_mode='daily', updated_by=?, updated_ts=? WHERE kind=?",
       (KINDS[kind][1], json.dumps(DEFAULT_OFFSETS), u["username"], now(), kind))
    audit(u, f"reminder schedule {kind} reset to defaults")
    return go("/reminders", f"{KINDS[kind][0]} schedule reset to the defaults.")


@router.post("/reminders/hour")
def reminders_hour_save(u=Depends(user), hour: str = Form(...)):
    _admin(u)
    if not hour.strip().isdigit() or not 0 <= int(hour) <= 23: return go("/reminders", "Not saved: the digest hour is 0 to 23.")
    old = digest_hour()
    ex("INSERT INTO settings(k, v) VALUES('ms_digest_hour', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(int(hour)),))
    audit(u, f"reminder digest hour changed {old} -> {int(hour)}")
    return go("/reminders", "Saved the digest hour.")


@router.post("/reminders/run")
def reminders_run(u=Depends(user)):
    _admin(u)
    from . import tenancy as ten
    with ten.as_org_scope(None):
        n, s = run_once()
    audit(u, f"reminder check run by hand: {n} new notice(s), {s} digest(s) raised")
    return go("/reminders", f"Checked now: {n} new notice(s), {s} digest(s) raised" + ("" if s or not n else f" (digests go out once a day at or after {digest_hour()}:00)") + ".")


JINJA = {}


# ── Pillar 155: Compliance Milestone Schedule & Notice Delivery Hygiene ───────

def audit_milestone_notice_delivery(*, top_n: int = 25) -> dict:
    """Audit ms_schedules, ms_notices, and ms_digests for disabled milestone schedules, overdue pending notices, and unsent/failed digests."""
    from ..db import q as _q
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    today_ymd = now.strftime("%Y-%m-%d")
    try:
        scheds = [dict(r) for r in _q("SELECT kind, enabled FROM ms_schedules LIMIT 200")]
    except Exception:
        scheds = []
    try:
        notices = [dict(r) for r in _q("SELECT id, kind, due_date, milestone, label, state FROM ms_notices ORDER BY id DESC LIMIT 500")]
    except Exception:
        notices = []
    try:
        digests = [dict(r) for r in _q("SELECT id, day, state, items, sent_ts FROM ms_digests ORDER BY id DESC LIMIT 500")]
    except Exception:
        digests = []
    disabled = [sc for sc in scheds if int(sc.get("enabled") or 0) == 0]
    overdue_pending = [n for n in notices if (n.get("state") or "").lower() == "pending" and (n.get("due_date") or "")[:10] < today_ymd]
    failed_digests = [d for d in digests if (d.get("state") or "").lower() in ("failed", "error") or ((d.get("state") or "").lower() == "claimed" and not (d.get("sent_ts") or "").strip())]
    findings = []
    for n in overdue_pending[:top_n]:
        findings.append({
            "severity": "high",
            "category": "milestone_notice_overdue_pending",
            "notice_id": n.get("id"),
            "detail": f"Milestone notice #{n.get('id')} ({n.get('kind')} / '{n.get('label')}') is still pending past due_date {n.get('due_date')}.",
        })
    for d in failed_digests[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "milestone_digest_unsent",
            "digest_id": d.get("id"),
            "detail": f"Milestone digest #{d.get('id')} ({d.get('day')}) is in state '{d.get('state')}' with no sent_ts.",
        })
    for sc in disabled[:top_n]:
        findings.append({
            "severity": "low",
            "category": "milestone_schedule_disabled",
            "kind": sc.get("kind"),
            "detail": f"Milestone reminder schedule '{sc.get('kind')}' is disabled.",
        })
    score = 100
    score -= min(45, len(overdue_pending) * 15)
    score -= min(35, len(failed_digests) * 15)
    score -= min(20, len(disabled) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.milestone_notice_delivery.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_schedules": len(scheds),
            "disabled_schedules": len(disabled),
            "overdue_pending_notices": len(overdue_pending),
            "unsent_or_failed_digests": len(failed_digests),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/milestone-notice-delivery-audit")
def api_milestone_notice_delivery_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_milestone_notice_delivery(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Compliance Milestone Schedule & Notice Delivery ({data['grade']} / {data['score']})",
            f"- Disabled Schedules: {sm['disabled_schedules']} | Overdue Pending Notices: {sm['overdue_pending_notices']} | Unsent/Failed Digests: {sm['unsent_or_failed_digests']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
