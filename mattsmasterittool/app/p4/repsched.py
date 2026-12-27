"""Report scheduling (B-33), built on the B-12 report registry and export pipeline and the B-13 query grammar.

A schedule is: a registry report key + the saved filter (the same f_<col>, q, sort, cols parameters as the export URL) + a format (CSV, XLSX, JSON, PDF)
+ when (simple or cron, in the install's time zone) + where it goes (email to an allow-listed recipient list, an in-app archive, or both).

Nothing here forks the export code. A run calls exports.authorize and exports.export, and the same per-user export rate limit as /export/<key>
(main._export_rate), as the schedule's owner, inside the owner's tenant scope (tenancy: platform admin = unscoped, tenant user = their organisations,
optionally narrowed to one organisation). The owner's permissions are read when the run starts, not when the schedule was made: a user who lost the
report, was disabled or lost the organisation gets a failed run (and is never given the data). Rows, SHA-256 and size come from the export's own headers.

Delivery: email through the SMTP settings already in MMIT (recipients must be the owner's own address or on the per-organisation allow-list, checked when the
schedule is saved and again at send time) and/or the archive (files under <data>/report_archive, hashed, with a row count, kept for the retention period).
Every run writes an audit line. Failures raise an alert; several in a row pause the schedule. Offline: no external service is used."""
from __future__ import annotations
import json
import os, re, io, json, hashlib, asyncio, threading, datetime as dt, smtplib, logging
from urllib.parse import parse_qsl, urlencode
from email.message import EmailMessage
from email.utils import make_msgid, formatdate
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, Response
from zoneinfo import ZoneInfo
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, render, audit
from .. import crontab, exports, reportreg
from . import tenancy as ten

log = logging.getLogger("mmit.repsched")
router = APIRouter()
ARCHIVE = os.path.join(DATA_DIR, "report_archive")
SCHEMA = """
CREATE TABLE IF NOT EXISTS rs_schedules(id INTEGER PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, org_id INTEGER, report_key TEXT NOT NULL, params TEXT NOT NULL DEFAULT '{}',
  fmt TEXT NOT NULL, freq TEXT NOT NULL, at_time TEXT, dow INTEGER, dom INTEGER, cron TEXT NOT NULL, tz TEXT NOT NULL,
  to_email INTEGER NOT NULL DEFAULT 0, recipients TEXT NOT NULL DEFAULT '', to_archive INTEGER NOT NULL DEFAULT 1, retention_days INTEGER NOT NULL DEFAULT 90, keep_max INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1, paused_reason TEXT, next_run TEXT, last_run TEXT, last_status TEXT, fail_count INTEGER NOT NULL DEFAULT 0, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS ix_rs_due ON rs_schedules(enabled, next_run);
CREATE TABLE IF NOT EXISTS rs_runs(id INTEGER PRIMARY KEY, sched_id INTEGER, sched_name TEXT, owner TEXT, org_id INTEGER, report_key TEXT, fmt TEXT, trigger TEXT, started TEXT, finished TEXT,
  status TEXT NOT NULL, rows INTEGER, size INTEGER, sha256 TEXT, filename TEXT, path TEXT, truncated INTEGER DEFAULT 0, archived INTEGER DEFAULT 0, purged INTEGER DEFAULT 0,
  email TEXT, error TEXT, filters TEXT);
CREATE INDEX IF NOT EXISTS ix_rs_runs_s ON rs_runs(sched_id, id);
CREATE TABLE IF NOT EXISTS rs_allow(id INTEGER PRIMARY KEY, org_id INTEGER, pattern TEXT NOT NULL, added_by TEXT, ts TEXT, UNIQUE(org_id, pattern));
"""
DEFAULTS = {"rs_enabled": "on", "rs_min_minutes": "15", "rs_retention_default": "90", "rs_retention_max": "365", "rs_pause_after": "5", "rs_email_max_mb": "10", "rs_max_per_user": "25", "rs_history_days": "730"}
KEEP_PARAMS = ("q", "sort", "cols", "group")
EMAIL_RX = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")
DOMAIN_RX = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")
MIME = {"csv": "text/csv", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "json": "application/json", "pdf": "application/pdf"}
_lock = threading.Lock()
_sweep = {"t": 0.0}

class RunError(Exception): pass
class Deferred(Exception): pass

# ---------------- settings ----------------
def cfg():
    c = dict(DEFAULTS)
    for r in q("SELECT k,v FROM settings WHERE k LIKE 'rs\\_%' ESCAPE '\\'"):
        if r["k"] in DEFAULTS and r["v"] not in (None, ""): c[r["k"]] = r["v"]
    return c

def _int(c, k, lo, hi):
    try: v = int(c.get(k)) 
    except (TypeError, ValueError): v = int(DEFAULTS[k])
    return max(lo, min(hi, v))

def enabled(c=None): return (c or cfg())["rs_enabled"] != "off"

def utc_now(): return dt.datetime.now(dt.timezone.utc)
def iso(t): return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
def parse_iso(s): return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc) if s else None
def local_tz():
    from .. import tzlocal
    try: ZoneInfo(tzlocal.current()); return tzlocal.current()
    except Exception: return "UTC"
def local_str(s):
    t = parse_iso(s)
    if not t: return ""
    z = ZoneInfo(local_tz()); l = t.astimezone(z); return l.strftime("%Y-%m-%d %H:%M ") + (l.tzname() or "")

def _audit(who, text): ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who or "system", text[:900]))

# ---------------- owner context: the same user dict the web dependency builds ----------------
def owner_ctx(username):
    rows = ten.q_raw("SELECT * FROM users WHERE username=?", (username,))
    if not rows: return None
    u = dict(rows[0])
    if u.get("active", 1) == 0: return None
    try:
        from . import auditlog as _al
        if _al.expired(u): return None
    except Exception: pass
    from ..db import canon_groups
    u["group_list"] = canon_groups(u.get("groups") or ""); ten.enrich_user(u); return u

class owner_scope:
    """Run as the owner: tenant scope exactly as their session would have it, optionally narrowed to the schedule's organisation."""
    def __init__(self, u, org_id):
        self.u, self.org_id, self.cm = u, org_id, None
    def __enter__(self):
        sc = ten.scope_for_user(self.u["username"])
        if self.org_id:
            if isinstance(sc, dict) and int(self.org_id) not in sc["allowed"]: raise RunError("the owner no longer has access to this organisation")
            self.cm = ten.as_org_scope(int(self.org_id))
        else:
            if isinstance(sc, dict) and sc.get("deny"): raise RunError("the owner is not a member of any organisation")
            self.cm = _forced(sc)
        return self.cm.__enter__()
    def __exit__(self, *e): return self.cm.__exit__(*e)

class _forced:
    def __init__(self, sc): self.sc, self.tok = sc, None
    def __enter__(self): self.tok = ten._forced_scope.set(self.sc); return self
    def __exit__(self, *e): ten._forced_scope.reset(self.tok); return False

# ---------------- recipients ----------------
def split_recipients(text):
    out = []
    for p in re.split(r"[\s,;]+", text or ""):
        p = p.strip().lower()
        if p and p not in out: out.append(p)
    return out

def allowed_patterns(org_id):
    return [r["pattern"] for r in q("SELECT pattern FROM rs_allow WHERE org_id IS ? OR org_id IS NULL", (org_id,))]

def check_recipients(owner_email, org_id, recips):
    """(allowed, refused). The owner's own address is always allowed; others need an exact or @domain allow-list entry for the organisation or global."""
    pats = {p.lower() for p in allowed_patterns(org_id)}; me = (owner_email or "").strip().lower(); ok_, bad = [], []
    for r in recips:
        good = EMAIL_RX.match(r) and ("\n" not in r and "\r" not in r) and (r == me or r in pats or ("@" + r.split("@", 1)[1]) in pats)
        (ok_ if good else bad).append(r)
    return ok_, bad

# ---------------- parameters (the saved B-13 filter) ----------------
def clean_params(raw, owner=None):
    """Query string or dict -> the saved filter. Keeps q, sort, cols, group and f_<col>; a saved view (view=<id>) is resolved to the query it holds."""
    items = parse_qsl(raw, keep_blank_values=False)[:60] if isinstance(raw, str) else list((raw or {}).items())
    p = {}
    for k, v in items:
        if k == "view" and str(v).isdigit():
            r = q("SELECT query, owner, shared FROM saved_views WHERE id=?", (int(v),), one=True)
            if r and (r.get("shared") or r.get("owner") == owner):
                for k2, v2 in parse_qsl(r["query"] or "", keep_blank_values=False)[:60]:
                    if k2 in KEEP_PARAMS or re.fullmatch(r"f_[a-z][a-z0-9_]*", k2): p.setdefault(k2, v2[:300])
            continue
        if (k in KEEP_PARAMS or re.fullmatch(r"f_[a-z][a-z0-9_]*", k)) and str(v).strip(): p[k] = str(v)[:300]
    return p

# ---------------- schedule definition ----------------
def build_cron(freq, at, dow, dom, cron_text):
    if freq == "cron":
        c = crontab.parse(cron_text); return c.expr
    return crontab.compile_simple(freq, at or "06:00", int(dow or 1), int(dom or 1))

def next_run_after(cron, tz, after=None):
    t = crontab.next_after(cron, after or utc_now(), tz); return iso(t) if t else None

def _fmt_filters(params):
    return "&".join(f"{k}={v}" for k, v in sorted(params.items()))[:300]

def visible(u, s):
    if u.get("is_platform_admin") or s["owner"] == u["username"]: return True
    return bool(s.get("org_id")) and int(s["org_id"]) in ten.admin_orgs(u)
def can_edit(u, s): return bool(u.get("is_platform_admin") or s["owner"] == u["username"])

def my_orgs(u):
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict): return [dict(r) for r in ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")]
    return [dict(r) for r in ten.q_raw("SELECT id, name FROM orgs WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY lower(name)", (json.dumps([int(i) for i in sorted(sc["allowed"]) or [0]]),))]

# ---------------- the run ----------------
def _body(resp):
    it = resp.body_iterator
    if hasattr(it, "__aiter__"):
        async def drain(): return b"".join([c if isinstance(c, bytes) else c.encode() async for c in it])
        return asyncio.run(drain())
    return b"".join(c if isinstance(c, bytes) else c.encode() for c in it)

def _arch_dir(sid):
    d = os.path.join(ARCHIVE, str(int(sid or 0))); os.makedirs(d, mode=0o700, exist_ok=True)
    try: os.chmod(ARCHIVE, 0o700); os.chmod(d, 0o700)
    except OSError: pass
    return d

def _write_archive(sid, rid, fname, data):
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", fname)[:120]; p = os.path.join(_arch_dir(sid), f"{rid}_{safe}")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data)
    return p

def _safe_path(p):
    if not p: return None
    rp = os.path.realpath(p)
    return rp if rp.startswith(os.path.realpath(ARCHIVE) + os.sep) and os.path.isfile(rp) else None

def _smtp():
    return {k: (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or "" for k in ("smtp_host", "smtp_port", "smtp_tls", "smtp_user", "smtp_pass", "smtp_from")}

def send_email(s, run, recips, data, fname, rows, sha, title, filters):
    st = _smtp()
    if not st["smtp_host"]: raise RunError("SMTP is not configured (Settings)")
    mb = _int(cfg(), "rs_email_max_mb", 1, 50); big = len(data) > mb * 1024 * 1024
    m = EmailMessage(); mark = (q("SELECT v FROM settings WHERE k='report_marking'", one=True) or {}).get("v") or ""
    m["Subject"] = re.sub(r"[\r\n]+", " ", f"{(mark + ' ') if mark else ''}Scheduled report: {title} ({rows} rows)")[:200]
    m["From"] = st["smtp_from"] or "itops@localhost"; m["To"] = ", ".join(recips); m["Date"] = formatdate(localtime=False); m["Message-ID"] = make_msgid(domain="mmit.invalid")
    m["Auto-Submitted"] = "auto-generated"; m["X-MMIT-Report"] = s["report_key"]; m["X-MMIT-Report-SHA256"] = sha
    body = [f"Scheduled report: {title}", f"Schedule: {s['name']} ({crontab.describe(s['cron'])})", f"Rows: {rows}", f"Format: {s['fmt'].upper()}", f"File: {fname}", f"SHA-256: {sha}", f"Filters: {filters or 'none'}"]
    if mark: body.insert(0, mark)
    if big: body.append(f"The file is {len(data) // 1024} KB, more than the {mb} MB email limit, so it is not attached. Open it from the report archive in MMIT.")
    body.append("This message was generated by MMIT. The attachment holds data you are allowed to see; handle it under your organisation's rules.")
    m.set_content("\n".join(body))
    if not big:
        mt, st_ = MIME[s["fmt"]].split("/"); m.add_attachment(data, maintype=mt, subtype=st_, filename=fname)
    elif not run["archived"]: raise RunError(f"file is larger than the {mb} MB email limit and the archive is off")
    with smtplib.SMTP(st["smtp_host"], int(st["smtp_port"] or 25), timeout=15) as sm:
        if st["smtp_tls"] == "on": sm.starttls()
        if st["smtp_user"]: sm.login(st["smtp_user"], st["smtp_pass"])
        sm.send_message(m)

def _rate(u):
    from ..main import _export_rate
    try: _export_rate(u)
    except HTTPException as e:
        if e.status_code == 429: raise Deferred()
        raise

def run_schedule(sid, trigger="schedule"):
    """One run of one schedule. Returns the run id (None when deferred or the schedule is gone). Never raises."""
    s = q("SELECT * FROM rs_schedules WHERE id=?", (sid,), one=True)
    if not s: return None
    if s.get("needs_review"):   # migrated from the old report email feature: nothing leaves until an owner or admin has reviewed it
        _audit(s["owner"], f"report: scheduled run refused sched={sid} reason=needs review"); return None
    started = iso(utc_now()); rid = ex("INSERT INTO rs_runs(sched_id,sched_name,owner,org_id,report_key,fmt,trigger,started,status,filters) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                       (s["id"], s["name"], s["owner"], s["org_id"], s["report_key"], s["fmt"], trigger, started, "running", _fmt_filters(json.loads(s["params"] or "{}"))))
    res = dict(status="failed", error="", rows=None, size=None, sha=None, fname=None, path=None, trunc=0, archived=0, email="")
    try:
        u = owner_ctx(s["owner"])
        if not u: raise RunError("the owner's account is disabled, expired or removed")
        params = json.loads(s["params"] or "{}")
        with owner_scope(u, s["org_id"]):
            from . import repcatalog
            if repcatalog.is_doc(s["report_key"]):
                if not repcatalog.doc_allowed(s["report_key"], u): raise RunError("the owner can no longer open this report")
            else:
                exports.authorize(s["report_key"], u)
                if s["report_key"] not in {d.key for d in reportreg.all_for(u)}: raise RunError("the owner can no longer open this report")
            _rate(u)
            if repcatalog.is_doc(s["report_key"]): resp = repcatalog.doc_export(s["report_key"], s["fmt"], params=params, who=u["username"], org_id=s["org_id"])
            else: resp = exports.export(s["report_key"], s["fmt"], params=params, who=u["username"])
            data = _body(resp)
        h = resp.headers; sha = hashlib.sha256(data).hexdigest()
        if h.get("x-export-sha256") and h["x-export-sha256"] != sha: raise RunError("the export bytes do not match their own digest")
        m = re.search(r"filename=([^;]+)", h.get("content-disposition", "")); fname = (m.group(1) if m else f"{s['report_key']}.{s['fmt']}").strip('"')
        res.update(rows=int(h.get("x-export-rows") or 0), size=len(data), sha=sha, fname=fname, trunc=1 if h.get("x-export-truncated") else 0)
        run = {"archived": 0}; errs = []
        if s["to_archive"]:
            res["path"] = _write_archive(s["id"], rid, fname, data); res["archived"] = run["archived"] = 1
        if s["to_email"]:
            ok_, bad = check_recipients(u.get("email"), s["org_id"], split_recipients(s["recipients"]))
            if bad: errs.append("recipients not allowed now: " + ", ".join(bad)[:120])
            if ok_:
                try: send_email(s, run, ok_, data, fname, res["rows"], sha, reportreg.REGISTRY[s["report_key"]].title if s["report_key"] in reportreg.REGISTRY else s["report_key"], _fmt_filters(params)); res["email"] = "sent to %d" % len(ok_)
                except Exception as e: res["email"] = "failed"; errs.append("email: " + (str(e) if isinstance(e, RunError) else type(e).__name__ + ": " + str(e))[:160])
            else: res["email"] = "failed"; errs.append("no allowed recipient left") if not bad else None
        else: res["email"] = "off"
        if (s.get("webhook_url") or "").strip():
            try: res["webhook"] = _post_webhook(s, rid, res, sha)
            except Exception as e: res["webhook"] = "failed"; errs.append("webhook: " + (str(e) if isinstance(e, RunError) else type(e).__name__)[:120])
        res["status"] = "partial" if errs else "ok"; res["error"] = "; ".join(e for e in errs if e)[:300]
    except Deferred:
        ex("DELETE FROM rs_runs WHERE id=?", (rid,))
        if trigger == "schedule": ex("UPDATE rs_schedules SET next_run=? WHERE id=?", (iso(utc_now() + dt.timedelta(seconds=60)), s["id"]))
        return None
    except HTTPException as e: res["error"] = f"{e.status_code}: {e.detail}"[:300]
    except RunError as e: res["error"] = str(e)[:300]
    except Exception as e:
        log.exception("report schedule %s", sid); res["error"] = f"{type(e).__name__}: {str(e)[:200]}"
    return _finish(s, rid, res, trigger)

def _finish(s, rid, r, trigger):
    ok_ = r["status"] == "ok"; fc = 0 if ok_ else int(s["fail_count"] or 0) + 1; fin = iso(utc_now())
    ex("UPDATE rs_runs SET finished=?, status=?, rows=?, size=?, sha256=?, filename=?, path=?, truncated=?, archived=?, email=?, error=?, webhook=? WHERE id=?",
       (fin, r["status"], r["rows"], r["size"], r["sha"], r["fname"], r["path"], r["trunc"], r["archived"], r["email"], r["error"], r.get("webhook"), rid))
    upd = "UPDATE rs_schedules SET last_run=?, last_status=?, fail_count=?, updated=?"; args = [fin, r["status"], fc, now()]
    c = cfg(); paused = False
    if not ok_ and fc >= _int(c, "rs_pause_after", 1, 100) and s["enabled"]:
        upd += ", enabled=0, paused_reason=?"; args.append(f"paused after {fc} failed runs in a row"); paused = True
    ex(upd + " WHERE id=?", (*args, s["id"]))
    _audit(s["owner"], f"report: scheduled run id={rid} sched={s['id']} key={s['report_key']} fmt={s['fmt']} rows={r['rows'] if r['rows'] is not None else ''} sha={(r['sha'] or '')[:12]} "
                       f"status={r['status']} email={r['email'] or 'off'} archive={r['archived']} trigger={trigger} owner={s['owner']}" + (f" error={r['error'][:120]}" if r["error"] else ""))
    if not ok_ and int(s.get("alert_on_failure") if s.get("alert_on_failure") is not None else 1):
        try:
            from .. import alerts
            alerts.fire("REPORT_SCHEDULE", "warning", f"Scheduled report '{s['name']}' ({s['report_key']}, owner {s['owner']}) {r['status']}: {r['error'] or 'see run history'}" + ("; schedule paused" if paused else ""), org_id=s["org_id"])
            ex("UPDATE rs_runs SET alert_recorded=1 WHERE id=?", (rid,))
        except Exception: log.exception("alert for schedule %s", s["id"])
    if paused: _audit(s["owner"], f"report: schedule paused automatically sched={s['id']} failures={fc}")
    try: sweep(s["id"])
    except Exception: log.exception("retention sweep")
    return rid

def _post_webhook(s, rid, res, sha):
    """Tell the schedule's webhook that a run finished. Metadata only (no report rows): schedule, run, report, status, rows, SHA-256.
    The URL is validated again now and the connection goes to the address that was validated (same protection as outbound webhooks)."""
    import httpx
    url, ip = ten._resolve_webhook_target(s["webhook_url"])
    ip_url, headers, ext = ten._pinned_webhook_request(url, ip)
    body = json.dumps({"event": "report.run", "schedule_id": s["id"], "schedule": s["name"], "run_id": rid, "org_id": s["org_id"], "report": s["report_key"],
                       "format": s["fmt"], "rows": res.get("rows"), "sha256": sha, "generated": iso(utc_now())}).encode()
    headers.update({"Content-Type": "application/json", "User-Agent": "MMIT-report-schedule"})
    with httpx.Client(timeout=10, follow_redirects=False) as c:
        r = c.post(ip_url, content=body, headers=headers, extensions=ext)
    if r.status_code >= 300: raise RunError(f"webhook answered HTTP {r.status_code}")
    return f"sent (HTTP {r.status_code})"

def kick(sid, trigger="manual"):
    if os.environ.get("MMIT_RS_NO_THREAD") == "1": return run_schedule(sid, trigger)
    threading.Thread(target=run_schedule, args=(sid, trigger), daemon=True, name="mmit-repsched-run").start()

# ---------------- scheduler tick, retention ----------------
def tick():
    c = cfg()
    if not enabled(c): return 0
    n = 0
    if not _lock.acquire(blocking=False): return 0
    try:
        cut = iso(utc_now() - dt.timedelta(minutes=30))
        for r in q("SELECT id, sched_id FROM rs_runs WHERE status='running' AND started<?", (cut,)):
            ex("UPDATE rs_runs SET status='failed', finished=?, error='interrupted (the server stopped during this run)' WHERE id=?", (iso(utc_now()), r["id"]))
        due = q("SELECT * FROM rs_schedules WHERE enabled=1 AND next_run IS NOT NULL AND next_run<=? ORDER BY next_run LIMIT 5", (iso(utc_now()),))
        for s in due:
            nxt = next_run_after(s["cron"], s["tz"])
            with conn() as cx: got = cx.execute("UPDATE rs_schedules SET next_run=? WHERE id=? AND enabled=1 AND next_run=?", (nxt, s["id"], s["next_run"])).rowcount
            if not got: continue
            run_schedule(s["id"], "schedule"); n += 1
        import time as _t
        if _t.time() - _sweep["t"] > 3600: _sweep["t"] = _t.time(); sweep()
    finally: _lock.release()
    return n

def _purge_file(r):
    p = _safe_path(r.get("path"))
    if p:
        try: os.remove(p)
        except OSError: pass
    ex("UPDATE rs_runs SET purged=1, path=NULL WHERE id=?", (r["id"],))

def sweep(sid=None):
    """Retention: archived files older than the schedule's days or beyond its keep-count are removed; the run row (hash, rows, time) stays as the record."""
    c = cfg(); hmax = _int(c, "rs_retention_max", 1, 3650); n = 0
    for s in (q("SELECT * FROM rs_schedules WHERE id=?", (sid,)) if sid else q("SELECT * FROM rs_schedules")):
        days = min(int(s["retention_days"] or 90), hmax); cut = iso(utc_now() - dt.timedelta(days=days))
        runs = q("SELECT * FROM rs_runs WHERE sched_id=? AND path IS NOT NULL AND purged=0 ORDER BY id DESC", (s["id"],))
        for i, r in enumerate(runs):
            if (r["finished"] or r["started"] or "") < cut or i >= int(s["keep_max"] or 60): _purge_file(r); n += 1
    for r in q("SELECT * FROM rs_runs WHERE path IS NOT NULL AND purged=0 AND (sched_id IS NULL OR sched_id NOT IN (SELECT id FROM rs_schedules))"): _purge_file(r); n += 1   # schedule deleted
    hist = iso(utc_now() - dt.timedelta(days=_int(c, "rs_history_days", 30, 3650)))
    ex("DELETE FROM rs_runs WHERE purged=1 AND finished<? ", (hist,))
    if n: _audit("system", f"report: archive retention removed {n} file(s)")
    return n

# ---------------- pages ----------------
def _go(url, msg=None):
    from urllib.parse import quote
    return RedirectResponse(url + (("&" if "?" in url else "?") + "msg=" + quote(msg) if msg else ""), 303)

def _need_staff(u):
    from .. import nav
    if nav.is_customer_only(u): raise HTTPException(403, "Scheduled reports are for staff accounts")

def _row(u, sid, edit=False):
    s = q("SELECT * FROM rs_schedules WHERE id=?", (sid,), one=True)
    if not s or not visible(u, s): raise HTTPException(404)
    if edit and not can_edit(u, s): raise HTTPException(403, "Only the owner or a platform admin can change this schedule")
    return s

def _decorate(s):
    s = dict(s); s["when"] = crontab.describe(s["cron"]); s["next_local"] = local_str(s["next_run"]) if s["enabled"] else ""; s["last_local"] = local_str(s["last_run"])
    s["filters"] = _fmt_filters(json.loads(s["params"] or "{}")); s["owner_show"] = s["owner"] or "(none)"; return s

@router.get("/reports/schedules")
def sched_list(request: Request, msg: str = "", u=Depends(user)):
    _need_staff(u)
    rows = [_decorate(s) for s in q("SELECT * FROM rs_schedules ORDER BY lower(name), id") if visible(u, s)]
    admin = bool(u.get("is_platform_admin")); c = cfg()
    return render(request, "repsched_list.html", u, rows=rows, msg=msg, admin=admin, cfg=c, on=enabled(c), smtp=bool(_smtp()["smtp_host"]), tz=local_tz(), can_allow=bool(admin or ten.admin_orgs(u)))

def _form_ctx(u, s=None, **kw):
    from . import repcatalog
    reps = reportreg.all_for(u)
    return dict(s=s, reports=[dict(key=d.key, title=d.title, category=d.category) for d in reps] + [dict(key=d["key"], title=d["title"], category=d["category"]) for d in repcatalog.docs_for(u)], orgs=my_orgs(u), admin=bool(u.get("is_platform_admin")), cfg=cfg(), tz=local_tz(),
                formats=exports.FORMATS, weekdays=list(enumerate(crontab.WEEKDAY_NAMES)), smtp=bool(_smtp()["smtp_host"]), **kw)

@router.get("/reports/schedules/new")
def sched_new(request: Request, report: str = "", u=Depends(user)):
    _need_staff(u)
    qs = {k: v for k, v in request.query_params.items() if k not in ("report", "msg")}; info = ""
    if qs.pop("legacy", None):   # coming from the report viewer: its filters use the older syntax
        qs, notes = legacy_to_b13(qs); info = ("Not carried over: " + "; ".join(notes)) if notes else ""
    pre = dict(report_key=report, query=urlencode(clean_params(qs, u["username"])), freq="daily", at_time="06:00", dow=1, dom=1, fmt="xlsx", to_archive=1, to_email=0, recipients="",
               retention_days=int(cfg()["rs_retention_default"]), keep_max=60, name="", cron="", org_id=None)
    return render(request, "repsched_form.html", u, **_form_ctx(u, pre, new=True, err="", info=info))

@router.get("/reports/schedules/{sid:int}/edit")
def sched_edit(request: Request, sid: int, u=Depends(user)):
    s = _row(u, sid, edit=True); s["query"] = urlencode(json.loads(s["params"] or "{}"))
    return render(request, "repsched_form.html", u, **_form_ctx(u, s, new=False, err=""))

def _save(u, sid, f):
    """Validate and store. Returns (id, error)."""
    c = cfg(); name = re.sub(r"\s+", " ", f["name"]).strip()
    if not name or len(name) > 80: return None, "Give the schedule a name (up to 80 characters)"
    key = f["report_key"].strip(); fmt = f["fmt"].strip().lower()
    if fmt not in exports.FORMATS: return None, "Format must be csv, xlsx, json or pdf"
    cur = q("SELECT * FROM rs_schedules WHERE id=?", (sid,), one=True) if sid else None
    owner = cur["owner"] if cur else u["username"]
    if cur and u.get("is_platform_admin") and (f.get("owner") or "").strip() and f["owner"].strip() != owner: owner = f["owner"].strip()   # platform admin may hand a schedule to another owner
    ou = owner_ctx(owner)
    if not ou: return None, "The owner's account is missing, disabled or expired: a platform admin must choose another owner"
    from . import repcatalog
    doc = repcatalog.is_doc(key)
    if doc:
        if not repcatalog.doc_allowed(key, ou): return None, "The owner cannot open that report, so it cannot be scheduled"
    elif key not in {d.key for d in reportreg.all_for(ou)}: return None, "The owner cannot open that report, so it cannot be scheduled"
    params = clean_params(f["query"], owner)
    try: cron = build_cron(f["freq"], f["at_time"], f["dow"], f["dom"], f["cron"])
    except (ValueError, TypeError) as e: return None, "Schedule: " + str(e)
    tz = local_tz(); gap = crontab.min_gap_minutes(cron, tz); mn = _int(c, "rs_min_minutes", 1, 1440)
    if gap < mn: return None, f"This schedule runs every {gap} minutes; the minimum is {mn}"
    nxt = next_run_after(cron, tz)
    if not nxt: return None, "This schedule never runs (check the day and month)"
    org = int(f["org_id"]) if str(f.get("org_id") or "").isdigit() else None
    if not ou.get("is_platform_admin"):
        mine = [o["id"] for o in my_orgs(ou)]
        if org is None and len(mine) == 1: org = mine[0]
        if org is None or org not in mine: return None, "Choose the organisation this report is for"
    elif org is not None and not ten.q_raw("SELECT 1 FROM orgs WHERE id=?", (org,)): return None, "Unknown organisation"
    to_email = 1 if f.get("to_email") else 0; to_arch = 1 if f.get("to_archive") else 0
    if not to_email and not to_arch: return None, "Choose at least one place for the report to go: email, the archive, or both"
    recips = split_recipients(f.get("recipients"))
    if to_email:
        if not recips or len(recips) > 20: return None, "Email needs one to twenty recipients"
        _, bad = check_recipients(ou.get("email"), org, recips)
        if bad: return None, "Not on the allowed recipient list for this organisation: " + ", ".join(bad)[:200] + ". Ask an administrator to add them."
    try: days = int(f.get("retention_days") or c["rs_retention_default"]); keep = int(f.get("keep_max") or 60)
    except ValueError: return None, "Retention must be numbers"
    days = max(1, min(days, _int(c, "rs_retention_max", 1, 3650))); keep = max(1, min(keep, 500))
    dup = q("SELECT id FROM rs_schedules WHERE owner=? AND lower(name)=lower(?) AND id IS NOT ?", (owner, name, sid), one=True)
    if dup: return None, "You already have a schedule with that name"
    if not sid and q("SELECT COUNT(*) n FROM rs_schedules WHERE owner=?", (u["username"],), one=True)["n"] >= _int(c, "rs_max_per_user", 1, 1000): return None, "Too many schedules for one user"
    try:   # dry run under the owner's own scope: an unknown filter column is a 400 here, not a failed run every night
        if not doc:
            with owner_scope(ou, org): reportreg.run(reportreg.get(key), params, me=owner, limit=1)
        elif key == "customer_report" and not org and not str(params.get("org") or "").isdigit(): return None, "The customer report needs an organisation: choose one"
    except HTTPException as e: return None, str(e.detail)
    except RunError as e: return None, str(e)
    vals = (name, org, key, json.dumps(params, sort_keys=True), fmt, f["freq"], f["at_time"] or None, int(f["dow"] or 0) if str(f.get("dow") or "").isdigit() else None,
            int(f["dom"] or 1) if str(f.get("dom") or "").isdigit() else None, cron, tz, to_email, ",".join(recips), to_arch, days, keep, nxt, now())
    if sid:
        ex("UPDATE rs_schedules SET name=?, org_id=?, report_key=?, params=?, fmt=?, freq=?, at_time=?, dow=?, dom=?, cron=?, tz=?, to_email=?, recipients=?, to_archive=?, retention_days=?, keep_max=?, next_run=?, updated=?, owner=?, needs_review=0, review_note=NULL WHERE id=?", (*vals, owner, sid))
        _audit(u["username"], f"report: schedule changed sched={sid} key={key} fmt={fmt} when='{cron}' owner={owner}" + (" review cleared (owner, organisation and recipients re-checked)" if cur["needs_review"] else "")); return sid, ""
    sid = ex("INSERT INTO rs_schedules(name,org_id,report_key,params,fmt,freq,at_time,dow,dom,cron,tz,to_email,recipients,to_archive,retention_days,keep_max,next_run,updated,owner,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (*vals, owner, now()))
    _audit(u["username"], f"report: schedule created sched={sid} key={key} fmt={fmt} when='{cron}' email={to_email} archive={to_arch} filters={_fmt_filters(params)[:120]}"); return sid, ""

FIELDS = ("name", "report_key", "query", "fmt", "freq", "at_time", "dow", "dom", "cron", "org_id", "recipients", "retention_days", "keep_max", "owner")
async def _fields(request):
    f = await request.form(); out = {k: str(f.get(k) or "") for k in FIELDS}; out["to_email"] = f.get("to_email"); out["to_archive"] = f.get("to_archive"); return out

@router.post("/reports/schedules")
async def sched_create(request: Request, u=Depends(user)):
    _need_staff(u); f = await _fields(request); sid, err = _save(u, None, f)
    if err: return render(request, "repsched_form.html", u, **_form_ctx(u, dict(f, to_email=1 if f["to_email"] else 0, to_archive=1 if f["to_archive"] else 0), new=True, err=err))
    return _go(f"/reports/schedules/{sid}", "Schedule created. First run: " + local_str(q("SELECT next_run FROM rs_schedules WHERE id=?", (sid,), one=True)["next_run"]))

@router.post("/reports/schedules/{sid:int}/edit")
async def sched_update(request: Request, sid: int, u=Depends(user)):
    s = _row(u, sid, edit=True); f = await _fields(request); _, err = _save(u, sid, f)
    if err: return render(request, "repsched_form.html", u, **_form_ctx(u, dict(s, **dict(f, to_email=1 if f["to_email"] else 0, to_archive=1 if f["to_archive"] else 0)), new=False, err=err))
    return _go(f"/reports/schedules/{sid}", "Saved")

@router.get("/reports/schedules/{sid:int}")
def sched_detail(request: Request, sid: int, msg: str = "", u=Depends(user)):
    s = _row(u, sid); runs = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC LIMIT 100", (sid,))
    for r in runs: r["started_local"] = local_str(r["started"])
    ok_, bad = check_recipients((owner_ctx(s["owner"]) or {}).get("email"), s["org_id"], split_recipients(s["recipients"]))
    return render(request, "repsched_detail.html", u, s=_decorate(s), runs=runs, msg=msg, can_edit=can_edit(u, s), tz=local_tz(), recips_bad=bad, upcoming=[local_str(iso(t)) for t in crontab.upcoming(s["cron"], utc_now(), s["tz"], 3)] if s["enabled"] else [])

def _action(u, sid, what):
    s = _row(u, sid)   # visible = may manage (owner, platform admin or the organisation's admin)
    return s

@router.post("/reports/schedules/{sid:int}/pause")
def sched_pause(sid: int, u=Depends(user)):
    s = _action(u, sid, "pause"); ex("UPDATE rs_schedules SET enabled=0, paused_reason=?, updated=? WHERE id=?", (f"paused by {u['username']}", now(), sid)); _audit(u["username"], f"report: schedule paused sched={sid}")
    return _go(f"/reports/schedules/{sid}", "Paused")

@router.post("/reports/schedules/{sid:int}/resume")
def sched_resume(sid: int, u=Depends(user)):
    s = _action(u, sid, "resume")
    if s["needs_review"]: return _go(f"/reports/schedules/{sid}", "This schedule came from the old report email feature and needs review first: open Edit, check the owner, organisation, filter and recipients, and save. Then resume it.")
    nxt = next_run_after(s["cron"], s["tz"])
    ex("UPDATE rs_schedules SET enabled=1, paused_reason=NULL, fail_count=0, next_run=?, updated=? WHERE id=?", (nxt, now(), sid)); _audit(u["username"], f"report: schedule resumed sched={sid} next={nxt}")
    return _go(f"/reports/schedules/{sid}", "Resumed. Next run " + local_str(nxt) + " (missed runs are not made up)")

@router.post("/reports/schedules/{sid:int}/run")
def sched_run(sid: int, u=Depends(user)):
    s = _action(u, sid, "run")
    if s["needs_review"]: return _go(f"/reports/schedules/{sid}", "Needs review first (owner, organisation, filter and recipients): open Edit and save")
    if not enabled(): return _go(f"/reports/schedules/{sid}", "Report scheduling is switched off")
    _audit(u["username"], f"report: schedule run requested sched={sid} by={u['username']}"); kick(sid, "manual")
    return _go(f"/reports/schedules/{sid}", "Run started (as the schedule's owner). Refresh in a moment.")

@router.post("/reports/schedules/{sid:int}/delete")
def sched_delete(sid: int, u=Depends(user)):
    s = _action(u, sid, "delete")
    for r in q("SELECT * FROM rs_runs WHERE sched_id=? AND path IS NOT NULL AND purged=0", (sid,)): _purge_file(r)
    ex("DELETE FROM rs_schedules WHERE id=?", (sid,)); _audit(u["username"], f"report: schedule deleted sched={sid} name={s['name'][:60]} owner={s['owner']}")
    return _go("/reports/schedules", "Deleted. Run records are kept; archived files were removed.")

def _run_visible(u, r):
    s = q("SELECT * FROM rs_schedules WHERE id=?", (r["sched_id"],), one=True)
    if s: return visible(u, s)
    return bool(u.get("is_platform_admin") or r["owner"] == u["username"])

def _verify_run(r):
    p = _safe_path(r.get("path"))
    if not p: return None, "file is no longer kept"
    data = open(p, "rb").read(); return data, ("" if hashlib.sha256(data).hexdigest() == r["sha256"] else "the stored file no longer matches its recorded SHA-256")

@router.get("/reports/schedules/runs/{rid:int}/download")
def run_download(rid: int, u=Depends(user)):
    r = q("SELECT * FROM rs_runs WHERE id=?", (rid,), one=True)
    if not r or not _run_visible(u, r): raise HTTPException(404)
    try: exports.authorize(r["report_key"], u)
    except HTTPException: raise HTTPException(403, "You no longer have access to this report")
    if not u.get("is_platform_admin") and r["owner"] != u["username"] and not (r["org_id"] and int(r["org_id"]) in ten.admin_orgs(u)): raise HTTPException(403)
    data, bad = _verify_run(r)
    if data is None: raise HTTPException(410, "This file was removed by the retention policy. The record (hash, rows, time) is kept.")
    if bad:
        _audit(u["username"], f"report: archive verification FAILED run={rid} sched={r['sched_id']} sha={r['sha256'][:12]}")
        try:
            from .. import alerts; alerts.fire("REPORT_ARCHIVE", "high", f"Archived report file for run {rid} no longer matches its SHA-256", org_id=r["org_id"])
        except Exception: pass
        raise HTTPException(409, bad)
    _audit(u["username"], f"report: archive download run={rid} sched={r['sched_id']} key={r['report_key']} sha={r['sha256'][:12]} by={u['username']}")
    return Response(data, media_type=MIME.get(r["fmt"], "application/octet-stream"), headers={"Content-Disposition": f"attachment; filename={r['filename']}", "X-Export-SHA256": r["sha256"], "X-Export-Rows": str(r["rows"] or 0)})

@router.post("/reports/schedules/runs/{rid:int}/resend")
def run_resend(rid: int, u=Depends(user)):
    r = q("SELECT * FROM rs_runs WHERE id=?", (rid,), one=True)
    if not r or not _run_visible(u, r): raise HTTPException(404)
    s = q("SELECT * FROM rs_schedules WHERE id=?", (r["sched_id"],), one=True)
    if not s or not s["to_email"] or not can_edit(u, s): raise HTTPException(403, "Email is not on for this schedule, or you are not its owner or an administrator")
    data, bad = _verify_run(r)
    if data is None or bad: return _go(f"/reports/schedules/{s['id']}", bad or "The file is no longer kept, so it cannot be sent again")
    ou = owner_ctx(s["owner"]); ok_, refused = check_recipients((ou or {}).get("email"), s["org_id"], split_recipients(s["recipients"]))
    if not ok_: return _go(f"/reports/schedules/{s['id']}", "No allowed recipient")
    try: send_email(s, {"archived": 1}, ok_, data, r["filename"], r["rows"], r["sha256"], s["name"], r["filters"]); res = "sent to %d" % len(ok_)
    except Exception as e: res = "failed: " + type(e).__name__
    ex("UPDATE rs_runs SET email=? WHERE id=?", (res, rid)); _audit(u["username"], f"report: scheduled report re-sent run={rid} sched={s['id']} email={res} by={u['username']}")
    return _go(f"/reports/schedules/{s['id']}", "Email " + res)

# ---------------- allow-list and settings ----------------
def _allow_orgs(u):
    return None if u.get("is_platform_admin") else sorted(ten.admin_orgs(u))

@router.get("/reports/schedules/allowlist")
def allow_page(request: Request, msg: str = "", u=Depends(user)):
    _need_staff(u); orgs = _allow_orgs(u)
    if orgs is not None and not orgs: raise HTTPException(403, "Only organisation administrators and platform admins manage recipient lists")
    rows = [r for r in q("SELECT a.*, o.name org FROM rs_allow a LEFT JOIN orgs o ON o.id=a.org_id ORDER BY lower(COALESCE(o.name,'')), lower(a.pattern)") if orgs is None or r["org_id"] in orgs]
    olist = [dict(r) for r in ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")]; olist = olist if orgs is None else [o for o in olist if o["id"] in orgs]
    return render(request, "repsched_allow.html", u, rows=rows, orgs=olist, msg=msg, admin=orgs is None)

@router.post("/reports/schedules/allowlist")
def allow_change(u=Depends(user), action: str = Form("add"), org_id: str = Form(""), pattern: str = Form(""), aid: str = Form("")):
    _need_staff(u); orgs = _allow_orgs(u)
    if orgs is not None and not orgs: raise HTTPException(403)
    if action == "delete":
        r = q("SELECT * FROM rs_allow WHERE id=?", (int(aid or 0),), one=True)
        if not r or (orgs is not None and r["org_id"] not in orgs): raise HTTPException(404)
        ex("DELETE FROM rs_allow WHERE id=?", (r["id"],)); _audit(u["username"], f"report: recipient allow-list removed {r['pattern']} org={r['org_id']}"); return _go("/reports/schedules/allowlist", "Removed")
    p = (pattern or "").strip().lower(); oid = int(org_id) if org_id.isdigit() else None
    if oid is None and orgs is not None: raise HTTPException(403, "Choose an organisation")
    if oid is not None and orgs is not None and oid not in orgs: raise HTTPException(403)
    if not (EMAIL_RX.match(p) or DOMAIN_RX.match(p)): return _go("/reports/schedules/allowlist", "Enter an email address (name@example.com) or a whole domain (@example.com)")
    if q("SELECT 1 FROM rs_allow WHERE org_id IS ? AND pattern=?", (oid, p), one=True): return _go("/reports/schedules/allowlist", "Already listed")
    ex("INSERT INTO rs_allow(org_id,pattern,added_by,ts) VALUES(?,?,?,?)", (oid, p, u["username"], now())); _audit(u["username"], f"report: recipient allow-list added {p} org={oid}")
    return _go("/reports/schedules/allowlist", "Added")

@router.post("/reports/schedules/settings")
def settings_save(u=Depends(user), rs_enabled: str = Form(""), rs_min_minutes: str = Form("15"), rs_retention_default: str = Form("90"), rs_retention_max: str = Form("365"),
                  rs_pause_after: str = Form("5"), rs_email_max_mb: str = Form("10"), rs_max_per_user: str = Form("25")):
    ten.require_platform(u)
    vals = {"rs_enabled": "on" if rs_enabled else "off"}
    for k, v, lo, hi in (("rs_min_minutes", rs_min_minutes, 1, 1440), ("rs_retention_default", rs_retention_default, 1, 3650), ("rs_retention_max", rs_retention_max, 1, 3650),
                         ("rs_pause_after", rs_pause_after, 1, 100), ("rs_email_max_mb", rs_email_max_mb, 1, 50), ("rs_max_per_user", rs_max_per_user, 1, 1000)):
        if not str(v).strip().isdigit() or not lo <= int(v) <= hi: return _go("/reports/schedules", f"{k}: whole number from {lo} to {hi}")
        vals[k] = str(int(v))
    for k, v in vals.items(): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    _audit(u["username"], "report: scheduling settings changed " + " ".join(f"{k}={v}" for k, v in vals.items())); return _go("/reports/schedules", "Saved")

# ---------------- the old report email schedules (reportview.report_schedules), moved onto this engine ----------------
LEGACY_FREQ = {"daily": ("daily", 0, 0), "weekly": ("weekly", 1, 0), "monthly": ("monthly", 0, 1)}
LEGACY_NOT_CARRIED = ("group", "sum", "from", "to", "days", "datecol", "max_days_left", "size")

def legacy_to_b13(p):
    """Viewer parameters (exact-match filters with ! and |, sort+dir, day ranges) -> the B-13 grammar. Returns (params, notes about what could not be carried)."""
    out, notes = {}, []
    for k, v in (p or {}).items():
        v = str(v)
        if not v.strip(): continue
        if k == "q": out["q"] = v[:300]
        elif k == "cols": out["cols"] = v[:300]
        elif k == "sort":
            out["sort"] = ("-" if str(p.get("dir")) == "desc" else "") + v
        elif k.startswith("f_") and re.fullmatch(r"f_[a-z][a-z0-9_]*", k):
            neg = v.startswith("!"); opts = [o for o in v.lstrip("!").split("|") if o != ""]
            if not opts: continue
            if not neg: out[k] = "=" + "|".join(opts)
            elif len(opts) == 1: out[k] = "!=" + opts[0]
            else: notes.append(f"{k}: 'not any of {len(opts)} values' has no single filter, re-enter it")
        elif k in LEGACY_NOT_CARRIED: notes.append(f"{k}={v} is a viewer option that scheduled exports do not use")
    return out, notes

def _ensure_cols():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(rs_schedules)")}
        for col, decl in (("needs_review", "INTEGER NOT NULL DEFAULT 0"), ("review_note", "TEXT"), ("legacy_id", "INTEGER")):
            if col not in have: c.execute(f"ALTER TABLE rs_schedules ADD COLUMN {col} {decl}")
        try:
            lh = {r[1] for r in c.execute("PRAGMA table_info(report_schedules)")}
            if lh and "migrated_to" not in lh: c.execute("ALTER TABLE report_schedules ADD COLUMN migrated_to INTEGER")
        except Exception: pass

def migrate_legacy():
    """One-time, idempotent. Every old schedule becomes a PAUSED schedule in 'needs review' state: the old feature recorded no tenant, did not check the owner's
    permissions or tenant scope when it ran, and mailed any address. Nothing is sent until an owner or administrator has opened it, checked the owner, organisation, filter and
    recipients (all re-validated on save, including the allow-list) and resumed it. The old rows are kept (disabled, marked migrated_to) for reference."""
    try: rows = ten.q_raw("SELECT * FROM report_schedules WHERE migrated_to IS NULL ORDER BY id")
    except Exception: return 0
    n = 0
    for r in rows:
        try: n += _migrate_one(dict(r))
        except Exception: log.exception("legacy schedule %s", r.get("id"))
    if n: _audit("system", f"report: {n} old report email schedule(s) moved to scheduled reports, all paused and marked needs review (owner, organisation, recipient allow-list)")
    return n

def _migrate_one(r):
    v = ten.q_raw("SELECT * FROM report_views WHERE id=?", (r["view_id"],)); v = dict(v[0]) if v else None
    if not v:
        with conn() as c: c.execute("UPDATE report_schedules SET migrated_to=-1, enabled=0 WHERE id=?", (r["id"],))
        _audit("system", f"report: old report email schedule {r['id']} dropped: its saved view no longer exists"); return 0
    try: p = json.loads(v["params"] or "{}")
    except ValueError: p = {}
    p.pop("r", None); params, notes = legacy_to_b13(p)
    freq, dow, dom = LEGACY_FREQ.get(r["freq"], LEGACY_FREQ["weekly"]); cron = crontab.compile_simple(freq, "06:00", dow or 1, dom or 1); tz = local_tz()
    owner = (r.get("owner") or "").strip()
    if not owner: owner = ""; notes.append("the old schedule had no owner: a platform admin must assign one")
    elif not ten.q_raw("SELECT 1 FROM users WHERE username=?", (owner,)): notes.append(f"the old owner '{owner}' no longer exists: a platform admin must assign one")
    org = None
    if owner and ten.q_raw("SELECT 1 FROM users WHERE username=?", (owner,)):
        sc = ten.scope_for_user(owner)
        if isinstance(sc, dict):
            mine = sorted(sc["allowed"] if sc.get("allowed") else [])
            if len(mine) == 1: org = mine[0]
            else: notes.append("the old schedule recorded no customer and the owner is in " + ("no" if not mine else str(len(mine))) + " organisations: choose the organisation")
        else: notes.append("platform-wide owner: choose an organisation, or leave it platform-wide on purpose")
    recips = [e for e in split_recipients(r.get("emails")) if EMAIL_RX.match(e)][:20]
    dropped = len(split_recipients(r.get("emails"))) - len(recips)
    if dropped: notes.append(f"{dropped} recipient(s) were not valid addresses and were dropped")
    notes.append("recipients must be the owner or on the allowed-recipient list for the organisation")
    name = re.sub(r"\s+", " ", f"{v['name']} (migrated {r['id']})").strip()[:80]
    note = "Moved from the old report email feature. " + "; ".join(notes) + "."
    sid = ex("INSERT INTO rs_schedules(name,owner,org_id,report_key,params,fmt,freq,at_time,dow,dom,cron,tz,to_email,recipients,to_archive,retention_days,keep_max,enabled,paused_reason,next_run,fail_count,created,updated,needs_review,review_note,legacy_id) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?,0,?,?,0,?,NULL,0,?,?,1,?,?)",
             (name, owner, org, v["report"], json.dumps(params, sort_keys=True), r["fmt"] if r["fmt"] in exports.FORMATS else "xlsx", freq, "06:00", dow, dom, cron, tz, ",".join(recips),
              int(DEFAULTS["rs_retention_default"]), 60, "migrated from the old report email schedule: needs owner and allow-list review", now(), now(), note, r["id"]))
    with conn() as c: c.execute("UPDATE report_schedules SET migrated_to=?, enabled=0 WHERE id=?", (sid, r["id"]))
    _audit("system", f"report: old report email schedule {r['id']} migrated to sched={sid} key={v['report']} owner={owner or '(none)'} org={org} recipients={len(recips)} state=paused needs_review")
    return 1

def for_report(u, key):
    """Schedules of one report the user may manage (for the report viewer page)."""
    return [_decorate(s) for s in q("SELECT * FROM rs_schedules WHERE report_key=? ORDER BY lower(name), id", (key,)) if visible(u, s)]

def migrate():
    _ensure_cols()
    migrate_legacy()


# ── Pillar 104: Scheduled Compliance Report Delivery & Ownership Hygiene ──────

def audit_scheduled_report_delivery(*, top_n: int = 25) -> dict:
    """Audit rs_schedules and rs_runs for ownerless schedules, failed report runs, and archived runs missing SHA-256."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        scheds = [dict(r) for r in q("SELECT id, name, owner, report_key FROM rs_schedules ORDER BY id DESC LIMIT 500")]
    except Exception:
        scheds = []
    try:
        runs = [dict(r) for r in q("SELECT id, sched_name, status, sha256, archived, error FROM rs_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    ownerless = [x for x in scheds if not (x.get("owner") or "").strip()]
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error") or bool((r.get("error") or "").strip())]
    missing_sha = [r for r in runs if int(r.get("archived") or 0) == 1 and not (r.get("sha256") or "").strip()]
    findings = []
    for x in ownerless[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "ownerless_report_schedule",
            "schedule_id": x.get("id"),
            "detail": f"Scheduled report '{x.get('name') or x.get('id')}' ({x.get('report_key')}) has no owner assigned.",
        })
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "failed_scheduled_report_run",
            "run_id": r.get("id"),
            "detail": f"Scheduled report run #{r.get('id')} ('{r.get('sched_name')}') failed: {r.get('error') or r.get('status')}.",
        })
    for r in missing_sha[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "archived_report_missing_sha256",
            "run_id": r.get("id"),
            "detail": f"Archived report run #{r.get('id')} ('{r.get('sched_name')}') has no SHA-256 integrity hash.",
        })
    score = 100
    score -= min(40, len(failed_runs) * 15)
    score -= min(30, len(ownerless) * 15)
    score -= min(30, len(missing_sha) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.scheduled_report_delivery.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_schedules": len(scheds),
            "ownerless_schedules": len(ownerless),
            "failed_runs": len(failed_runs),
            "archived_missing_sha256": len(missing_sha),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/scheduled-report-delivery-audit")
def api_scheduled_report_delivery_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_scheduled_report_delivery(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Scheduled Compliance Report Delivery & Ownership Hygiene ({data['grade']} / {data['score']})",
            f"- Schedules: {sm['total_schedules']} (ownerless {sm['ownerless_schedules']}) | Failed Runs: {sm['failed_runs']} | Archived Missing SHA-256: {sm['archived_missing_sha256']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
