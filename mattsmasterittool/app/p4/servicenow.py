"""ServiceNow ITSM integration (beta, opt-in, OFF by default): Admin > ServiceNow (/integrations/servicenow).

One connection per customer (organization) plus one platform connection for records that belong to no customer. Each connection
is set up by that customer's tenant admin (or a global admin): instance URL, Basic auth (OAuth client credentials optional), the
password / client secret Fernet-encrypted at rest with MMIT's app key and never shown again, a Test connection button, CSRF on
every change and an audit line for every change (never the secret).

What it does (ISO/IEC 20000-1 8.6.1 incident management, 8.5.1 change management, 8.2.6 configuration information; NIST 800-53
AU-2 / AU-3 / AU-12 audit records, CM-3 change control, CM-8 component inventory, IR-5 / IR-6 incident tracking and reporting):
* Incidents: an urgent MMIT alert (severity in the connection's urgent list, default critical + high, raised after incidents were
  turned on) opens ONE ServiceNow incident. The same condition again (same kind + message + customer while the incident is open)
  adds a work note instead of a second incident; repeats suppressed by the alert de-dup window are counted and summarised in one
  work note per cycle. When every MMIT alert linked to the incident has cleared, MMIT resolves it (state 6, resolution code +
  notes). The incident number shows in the Alerts view and its state is read back on a schedule (default every 15 min) or on demand.
* Change requests: new MMIT changes (any workflow that files an MMIT change: the change form, Server and Network patching including
  PAN-OS / FortiGate upgrades, firewall rule requests, IPsec tunnels, config drift, certificate automation, problems) are sent as
  change_request records once they leave Draft, when "Change requests" is on; any change can also be sent by hand from its page.
  ServiceNow's approval and state are read back and shown on the MMIT change (MMIT's own approvals stay authoritative).
* CMDB: one-way push of the customer's MMIT assets to cmdb_ci (or another cmdb_ci* / u_* class), idempotent on correlation_id
  "mmit-<install>-asset-<id>", always after a dry-run preview (the Push button needs a preview from the last 30 minutes).
Every create looks the record up by correlation_id first, so a crash or a second worker never creates a duplicate. Network work
runs in one background thread (never in the request that raised the alert), with timeouts, retry with backoff on 429 / 5xx and a
growing pause after failures. Nothing is ever sent while the connection is disabled."""
import datetime as dt, json, logging, re, threading, time
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import conn, now
from ..main import user, render, audit
from ..main_p2 import go
from . import snow_client as snc

router = APIRouter()
log = logging.getLogger("mmit.servicenow")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sn_connections(id INTEGER PRIMARY KEY, scope_key TEXT UNIQUE NOT NULL, org_id INTEGER, enabled INTEGER DEFAULT 0,
  instance_url TEXT, auth_type TEXT DEFAULT 'basic', username TEXT, client_id TEXT, secret_enc TEXT,
  incidents_on INTEGER DEFAULT 0, incident_watermark INTEGER DEFAULT 0, urgent_sevs TEXT DEFAULT 'critical,high', assignment_group TEXT, caller_id TEXT,
  close_code TEXT DEFAULT 'Solution provided', changes_on INTEGER DEFAULT 0, change_watermark INTEGER DEFAULT 0, cmdb_class TEXT DEFAULT 'cmdb_ci',
  poll_minutes INTEGER DEFAULT 15, last_test_ts TEXT, last_test_ok INTEGER, last_test_msg TEXT, last_sync_ts TEXT, last_poll_ts TEXT,
  last_cmdb_preview_ts TEXT, updated TEXT, updated_by TEXT);
CREATE TABLE IF NOT EXISTS sn_links(id INTEGER PRIMARY KEY, conn_id INTEGER NOT NULL, org_id INTEGER, kind TEXT NOT NULL, local_id INTEGER NOT NULL,
  sn_table TEXT, sys_id TEXT, number TEXT, state TEXT, approval TEXT, repeats INTEGER DEFAULT 0, last_repeat TEXT, resolved_pushed INTEGER DEFAULT 0,
  last_sync TEXT, last_error TEXT, created TEXT, UNIQUE(conn_id, kind, local_id));
CREATE INDEX IF NOT EXISTS ix_sn_links_sys ON sn_links(sys_id);
CREATE INDEX IF NOT EXISTS ix_sn_links_kind ON sn_links(kind, local_id);
CREATE TABLE IF NOT EXISTS sn_log(id INTEGER PRIMARY KEY, ts TEXT, conn_id INTEGER, org_id INTEGER, who TEXT, action TEXT, ref TEXT, ok INTEGER,
  status INTEGER, message TEXT);
CREATE INDEX IF NOT EXISTS ix_sn_log_conn ON sn_log(conn_id, id);
"""
SEVERITIES = ("critical", "high", "warning")          # selectable as "urgent" (alphabetical)
POLL_MINUTES = (5, 15, 30, 60)
AUTH_TYPES = (("basic", "Basic (user name + password)"), ("oauth", "OAuth 2.0 client credentials (optional)"))
INC_STATE = {"1": "New", "2": "In Progress", "3": "On Hold", "6": "Resolved", "7": "Closed", "8": "Canceled"}
INC_DONE = ("6", "7", "8")
CHG_STATE = {"-5": "New", "-4": "Assess", "-3": "Authorize", "-2": "Scheduled", "-1": "Implement", "0": "Review", "3": "Closed", "4": "Canceled"}
CHG_DONE = ("3", "4")
CHG_TYPE = {"Emergency": "emergency", "Normal": "normal", "Standard": "standard"}
CHG_RISK = {"Critical": "1", "Very High": "1", "High": "2", "Medium": "3", "Moderate": "3", "Low": "4"}
SEV_IMPACT = {"critical": ("1", "1"), "high": ("2", "2"), "warning": ("3", "2")}   # severity -> (impact, urgency)
CLASS_RE = re.compile(r"^(cmdb_ci[a-z0-9_]*|u_[a-z0-9_]+)$")
REF_RE = re.compile(r"^[\w .@\-]{0,80}$")
MAX_CREATES = 50              # per connection per cycle (bounded runtime; the rest go next cycle)
MAX_CMDB = 2000
PREVIEW_TTL = 1800
_RUN = threading.Lock()
_FAIL = {}                    # conn_id -> (retry_after_epoch, failures)


# ---------------------------------------------------------------- db helpers (raw: callers authorize first; background has no scope)
def _q(sql, args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _one(sql, args=()):
    r = _q(sql, args); return r[0] if r else None


def _x(sql, args=()):
    with conn() as c:
        cur = c.execute(sql, args); return cur.lastrowid, cur.rowcount


def migrate():
    """Idempotent: tables come from SCHEMA (IF NOT EXISTS); later columns are added only when missing."""
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(sn_connections)")}
        for col, decl in (("incident_watermark", "INTEGER DEFAULT 0"), ("change_watermark", "INTEGER DEFAULT 0"), ("last_cmdb_preview_ts", "TEXT"),
                          ("poll_minutes", "INTEGER DEFAULT 15"), ("close_code", "TEXT DEFAULT 'Solution provided'")):
            if col not in have: c.execute(f"ALTER TABLE sn_connections ADD COLUMN {col} {decl}")


def install_key():
    try:
        from .. import meta
        return re.sub(r"[^a-z0-9]", "", meta.install_id().lower())[:12] or "local"
    except Exception:
        return "local"


def corr(kind, local_id): return f"mmit-{install_key()}-{kind}-{local_id}"


def scope_key(org_id): return "platform" if org_id is None else f"org:{int(org_id)}"


def get_conn(org_id):
    return _one("SELECT * FROM sn_connections WHERE scope_key=?", (scope_key(org_id),))


def slog(c, action, ref="", ok=True, status=0, message="", who="system"):
    _x("INSERT INTO sn_log(ts,conn_id,org_id,who,action,ref,ok,status,message) VALUES(?,?,?,?,?,?,?,?,?)",
       (now(), c["id"] if c else None, c.get("org_id") if c else None, who, action, ref, 1 if ok else 0, int(status or 0), (message or "")[:500]))


def secrets_of(c):
    if not c or not c.get("secret_enc"): return {}
    from .. import cloud
    try: return cloud.dec(c["secret_enc"])
    except Exception: return {}


def client_for(c, **kw):
    s = secrets_of(c)
    return snc.Client(c["instance_url"], auth=c.get("auth_type") or "basic", username=c.get("username") or "", password=s.get("password", ""),
                      client_id=c.get("client_id") or "", client_secret=s.get("client_secret", ""), **kw)


def _org_cond(c, col="org_id"):
    return (f"{col} IS NULL", ()) if c.get("org_id") is None else (f"{col}=?", (c["org_id"],))


def urgent_list(c): return [s for s in (c.get("urgent_sevs") or "").split(",") if s in SEVERITIES]


def instance_link(c, table, sys_id):
    return f"{c['instance_url']}/nav_to.do?uri={table}.do%3Fsys_id%3D{sys_id}" if c and sys_id else ""


# ---------------------------------------------------------------- repeats: wrap alerts.fire (count de-dup-suppressed repeats)
from .. import alerts as _alerts
_inner_fire = _alerts.fire
_EN_CACHE = [0.0, False]


def _any_enabled():
    if time.time() - _EN_CACHE[0] > 30:
        try: _EN_CACHE[1] = bool(_one("SELECT 1 x FROM sn_connections WHERE enabled=1 AND incidents_on=1 LIMIT 1"))
        except Exception: _EN_CACHE[1] = False
        _EN_CACHE[0] = time.time()
    return _EN_CACHE[1]


def _fire(kind, severity, message, org_id=None, **kw):
    if not _any_enabled() or (severity or "").lower() not in SEVERITIES:
        return _inner_fire(kind, severity, message, org_id=org_id, **kw)
    try: before = (_one("SELECT MAX(id) m FROM alerts") or {}).get("m") or 0
    except Exception: before = None
    oid = _inner_fire(kind, severity, message, org_id=org_id, **kw)
    try:
        after = (_one("SELECT MAX(id) m FROM alerts") or {}).get("m") or 0
        if before is not None and after == before:      # suppressed by the de-dup window: count it on the open linked incident
            a = _one("SELECT a.id FROM alerts a JOIN sn_links l ON l.kind='incident' AND l.local_id=a.id WHERE a.kind=? AND a.message=? "
                     "AND a.org_id IS ? AND a.resolved_ts IS NULL ORDER BY a.id LIMIT 1", (kind, message, oid))
            if a: _x("UPDATE sn_links SET repeats=repeats+1, last_repeat=? WHERE kind='incident' AND local_id=?", (now(), a["id"]))
    except Exception:
        log.debug("servicenow repeat count skipped", exc_info=True)
    return oid
_alerts.fire = _fire


# ---------------------------------------------------------------- incidents
def _fatal(e):
    """Errors that mean "stop this cycle" (instance unreachable, credentials refused, rate limited or failing after retries)."""
    return e.status in (0, 401, 403, 429) or e.status >= 500


def _find_by_corr(cl, table, key):
    rows = cl.list(table, query=f"correlation_id={key}", fields="sys_id,number,state,approval", limit=1, max_records=1)
    return rows[0] if rows else None


_CC_WARN = {}                                   # conn id -> last fallback warning logged (one activity line per distinct warning)
_CC_CACHE = {}                                  # (conn id, instance url) -> (ts, [(value, label)]) active incident resolution codes
CC_TTL = 3600
DEFAULT_CLOSE_CODE = "Solution provided"


def close_code_choices(c, cl, refresh=False):
    """Active incident resolution codes (close_code) of this connection's instance, from sys_choice; cached per connection for an hour.
    -> [(value, label)]. Raises SNError when sys_choice can't be read (callers then keep the configured code)."""
    key = (c.get("id"), c.get("instance_url")); hit = _CC_CACHE.get(key)
    if hit and not refresh and time.time() - hit[0] < CC_TTL: return hit[1]
    rows = cl.list("sys_choice", query="name=incident^element=close_code^inactive=false^ORDERBYsequence", fields="value,label,language,sequence",
                   limit=200, max_records=1000)
    en = [r for r in rows if (r.get("language") or "en") == "en"] or rows
    out = []
    for r in en:
        v = r.get("value") or ""
        if v and v not in [x[0] for x in out]: out.append((v, r.get("label") or v))
    if out: _CC_CACHE[key] = (time.time(), out)
    return out


def pick_close_code(want, choices):
    """-> a valid value: the configured code when it is a choice (or matches a label), else a permanent-fix / 'Solution provided'-like
    choice, else the first resolved-type choice, else the first choice."""
    vals = [v for v, _ in choices]
    norm = lambda s: re.sub(r"\s+", " ", (s or "").replace("\u2013", "-").replace("\u2014", "-")).strip().lower()
    for v in vals:
        if v == want: return v
    for v, lab in choices:
        if norm(want) in (norm(v), norm(lab)): return v
    for v, lab in choices:
        if "solution provided" in norm(v) or "permanent" in norm(v) or "permanent" in norm(lab): return v
    for v, lab in choices:
        if norm(lab).startswith("resolved") or norm(v).startswith("resolved"): return v
    return vals[0] if vals else want


def resolve_close_code(c, cl, refresh=False):
    """-> (code to send, warning or ''). The configured code is kept when it is valid or the instance's choices can't be read."""
    want = c.get("close_code") or DEFAULT_CLOSE_CODE
    try: choices = close_code_choices(c, cl, refresh)
    except snc.SNError as e:
        log.debug("servicenow: resolution codes not readable: %s", e.short()); return want, ""
    if not choices: return want, ""
    code = pick_close_code(want, choices)
    if code == want: return want, ""
    return code, (f"Warning: resolution code '{want}' is not a choice on this instance, so MMIT uses '{code}'. "
                  f"Valid codes: {', '.join(v for v, _ in choices)}")


def incident_payload(c, a):
    sev = (a.get("severity") or "").lower(); imp, urg = SEV_IMPACT.get(sev, ("3", "3"))
    asset = a.get("asset_name") or (f"asset #{a['asset_id']}" if a.get("asset_id") else "")
    d = {"short_description": f"[MMIT] {a.get('kind')}: {a.get('message') or ''}"[:160],
         "description": "\n".join(x for x in (f"MMIT alert #{a['id']} ({a.get('kind')}, severity {a.get('severity')}) raised {a.get('ts')}.",
                                               f"Device: {asset}" if asset else "", f"Message: {a.get('message') or ''}",
                                               "Opened automatically by MMIT. MMIT resolves this incident when the alert clears.") if x),
         "impact": imp, "urgency": urg, "correlation_id": corr("alert", a["id"]), "correlation_display": "MMIT"}
    if c.get("assignment_group"): d["assignment_group"] = c["assignment_group"]
    if c.get("caller_id"): d["caller_id"] = c["caller_id"]
    return d


def sync_incidents(c, cl, who="system"):
    out = {"opened": 0, "attached": 0, "noted": 0, "resolved": 0, "errors": 0}
    sevs = urgent_list(c)
    oid = c.get("org_id")
    if sevs:
        sev_set = {x.lower() for x in sevs}
        raw_cand = _q("SELECT a.*, (SELECT name FROM assets s WHERE s.id=a.asset_id) asset_name FROM alerts a WHERE a.resolved_ts IS NULL AND a.org_id IS ? "
                      "AND a.id>? AND NOT EXISTS(SELECT 1 FROM sn_links l WHERE l.conn_id=? "
                      "AND l.kind='incident' AND l.local_id=a.id) ORDER BY a.id", (oid, int(c.get("incident_watermark") or 0), c["id"]))
        cand = [a for a in raw_cand if (a.get("severity") or "").lower() in sev_set][:MAX_CREATES]
    else: cand = []
    for a in cand:
        # same condition already has an open incident -> attach + work note (one incident per open alert condition)
        prev = _one("SELECT l.* FROM sn_links l JOIN alerts p ON p.id=l.local_id WHERE l.conn_id=? AND l.kind='incident' AND l.sys_id IS NOT NULL "
                    "AND l.resolved_pushed=0 AND COALESCE(l.state,'1') NOT IN ('6','7','8') AND p.kind=? AND p.message=? AND p.org_id IS ? ORDER BY l.id LIMIT 1",
                    (c["id"], a["kind"], a["message"], a.get("org_id")))
        _, claimed = _x("INSERT OR IGNORE INTO sn_links(conn_id,org_id,kind,local_id,sn_table,created) VALUES(?,?,?,?,?,?)",
                        (c["id"], c.get("org_id"), "incident", a["id"], "incident", now()))
        if not claimed: continue
        try:
            if prev:
                cl.update("incident", prev["sys_id"], {"work_notes": f"MMIT: the same alert was raised again as alert #{a['id']} at {a['ts']}."})
                _x("UPDATE sn_links SET sys_id=?, number=?, state=?, last_sync=? WHERE conn_id=? AND kind='incident' AND local_id=?",
                   (prev["sys_id"], prev["number"], prev["state"], now(), c["id"], a["id"]))
                out["attached"] += 1; slog(c, "incident.attach", f"alert #{a['id']} -> {prev['number']}", who=who)
                continue
            rec = _find_by_corr(cl, "incident", corr("alert", a["id"])) or cl.create("incident", incident_payload(c, a))
            _x("UPDATE sn_links SET sys_id=?, number=?, state=?, last_sync=?, last_error=NULL WHERE conn_id=? AND kind='incident' AND local_id=?",
               (rec.get("sys_id"), rec.get("number"), rec.get("state") or "1", now(), c["id"], a["id"]))
            out["opened"] += 1; slog(c, "incident.open", f"alert #{a['id']} -> {rec.get('number')}", who=who)
            audit(None, f"servicenow: incident {rec.get('number')} opened for alert #{a['id']} ({a['kind']})")
        except snc.SNError as e:
            _x("DELETE FROM sn_links WHERE conn_id=? AND kind='incident' AND local_id=? AND sys_id IS NULL", (c["id"], a["id"]))
            out["errors"] += 1; slog(c, "incident.open", f"alert #{a['id']}", ok=False, status=e.status, message=e.short(), who=who)
            if _fatal(e): raise
    # repeats counted by the fire() wrapper -> one work note per incident per cycle
    for l in _q("SELECT * FROM sn_links WHERE conn_id=? AND kind='incident' AND repeats>0 AND sys_id IS NOT NULL AND resolved_pushed=0", (c["id"],)):
        if (l.get("state") or "1") in INC_DONE:
            _x("UPDATE sn_links SET repeats=0 WHERE id=?", (l["id"],)); continue
        try:
            cl.update("incident", l["sys_id"], {"work_notes": f"MMIT: alert #{l['local_id']} repeated {l['repeats']} more time(s); latest {l['last_repeat']}."})
            _x("UPDATE sn_links SET repeats=0, last_sync=? WHERE id=?", (now(), l["id"])); out["noted"] += 1
            slog(c, "incident.note", f"alert #{l['local_id']} -> {l['number']} (+{l['repeats']})", who=who)
        except snc.SNError as e:
            out["errors"] += 1; slog(c, "incident.note", l.get("number") or "", ok=False, status=e.status, message=e.short(), who=who)
    # resolve: every alert linked to the incident has cleared
    for sid in [r["sys_id"] for r in _q("SELECT DISTINCT sys_id FROM sn_links WHERE conn_id=? AND kind='incident' AND sys_id IS NOT NULL AND resolved_pushed=0", (c["id"],))]:
        ls = _q("SELECT l.*, a.id aid, a.resolved_ts FROM sn_links l LEFT JOIN alerts a ON a.id=l.local_id WHERE l.conn_id=? AND l.kind='incident' AND l.sys_id=?", (c["id"], sid))
        if not all(x.get("aid") is None or x.get("resolved_ts") for x in ls): continue      # an alert that no longer exists counts as cleared
        num = ls[0].get("number")
        if (ls[0].get("state") or "1") in INC_DONE:       # already resolved / closed / canceled in ServiceNow: nothing to send
            _x("UPDATE sn_links SET resolved_pushed=1 WHERE conn_id=? AND sys_id=?", (c["id"], sid)); continue
        ids = ", ".join(f"#{x['local_id']}" for x in ls); last = max([x["resolved_ts"] for x in ls if x.get("resolved_ts")] or [now()])
        try:
            code, warn = resolve_close_code(c, cl)
            if warn and _CC_WARN.get(c["id"]) != warn:
                _CC_WARN[c["id"]] = warn; slog(c, "incident.close_code", num or "", message=warn, who=who)
            rec = cl.update("incident", sid, {"state": "6", "close_code": code,
                                              "close_notes": f"Resolved by MMIT: alert(s) {ids} cleared (last at {last})."})
            _x("UPDATE sn_links SET resolved_pushed=1, state=?, last_sync=?, last_error=NULL WHERE conn_id=? AND sys_id=?", (rec.get("state") or "6", now(), c["id"], sid))
            out["resolved"] += 1; slog(c, "incident.resolve", f"{num} (alerts {ids})", who=who)
            audit(None, f"servicenow: incident {num} resolved (MMIT alert(s) {ids} cleared)")
        except snc.SNError as e:
            _x("UPDATE sn_links SET last_error=? WHERE conn_id=? AND sys_id=?", (e.short()[:300], c["id"], sid))
            out["errors"] += 1; slog(c, "incident.resolve", num or "", ok=False, status=e.status, message=e.short(), who=who)
    return out


# ---------------------------------------------------------------- change requests
def _utc(local):
    if not local: return ""
    try:
        d = dt.datetime.fromisoformat(str(local).replace("T", " ")[:19])
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ""


def change_payload(c, ch):
    key = ch.get("change_key") or f"CHG{int(ch['id']):07d}"
    d = {"short_description": f"[MMIT] {key} {ch.get('title') or ''}"[:160],
         "description": ((ch.get("description") or "") + f"\n\nFiled from MMIT change {key} (#{ch['id']}), status {ch.get('status')}, requested by {ch.get('requester') or 'MMIT'}.").strip(),
         "type": CHG_TYPE.get(ch.get("change_type") or "", "normal"), "risk": CHG_RISK.get(ch.get("risk") or "", "3"),
         "correlation_id": corr("change", ch["id"]), "correlation_display": "MMIT"}
    for src, dst in (("backout", "backout_plan"), ("impl_plan", "implementation_plan"), ("test_plan", "test_plan")):
        if ch.get(src): d[dst] = ch[src]
    s, e = _utc(ch.get("start")), _utc(ch.get("end"))
    if s: d["start_date"] = s
    if e: d["end_date"] = e
    if c.get("assignment_group"): d["assignment_group"] = c["assignment_group"]
    return d


def push_change(c, cl, ch, who="system"):
    """Create (or find by correlation_id) the change_request for one MMIT change. -> link row."""
    _, claimed = _x("INSERT OR IGNORE INTO sn_links(conn_id,org_id,kind,local_id,sn_table,created) VALUES(?,?,?,?,?,?)",
                    (c["id"], c.get("org_id"), "change", ch["id"], "change_request", now()))
    l = _one("SELECT * FROM sn_links WHERE conn_id=? AND kind='change' AND local_id=?", (c["id"], ch["id"]))
    if l and l.get("sys_id"): return l
    if not claimed and l and l.get("created") and l["created"] > (dt.datetime.now() - dt.timedelta(minutes=5)).isoformat(sep=" ")[:19]:
        return l                                          # another worker is creating it right now
    try:
        rec = _find_by_corr(cl, "change_request", corr("change", ch["id"])) or cl.create("change_request", change_payload(c, ch))
    except snc.SNError as e:
        _x("DELETE FROM sn_links WHERE conn_id=? AND kind='change' AND local_id=? AND sys_id IS NULL", (c["id"], ch["id"]))
        slog(c, "change.create", f"change #{ch['id']}", ok=False, status=e.status, message=e.short(), who=who); raise
    _x("UPDATE sn_links SET sys_id=?, number=?, state=?, approval=?, last_sync=?, last_error=NULL WHERE conn_id=? AND kind='change' AND local_id=?",
       (rec.get("sys_id"), rec.get("number"), rec.get("state"), rec.get("approval"), now(), c["id"], ch["id"]))
    slog(c, "change.create", f"change #{ch['id']} -> {rec.get('number')}", who=who)
    audit(None if who == "system" else {"username": who}, f"servicenow: change request {rec.get('number')} filed for MMIT change #{ch['id']}")
    return _one("SELECT * FROM sn_links WHERE conn_id=? AND kind='change' AND local_id=?", (c["id"], ch["id"]))


def sync_changes(c, cl, who="system"):
    out = {"filed": 0, "errors": 0}
    oid = c.get("org_id")
    for ch in _q("SELECT * FROM changes WHERE org_id IS ? AND id>? AND COALESCE(status,'Draft') NOT IN ('Draft') AND COALESCE(demo,0)=0 "
                 "AND id NOT IN (SELECT local_id FROM sn_links WHERE conn_id=? AND kind='change') ORDER BY id LIMIT ?",
                 (oid, int(c.get("change_watermark") or 0), c["id"], MAX_CREATES)):
        try: push_change(c, cl, ch, who); out["filed"] += 1
        except snc.SNError as e:
            out["errors"] += 1
            if _fatal(e): raise
    return out


# ---------------------------------------------------------------- read state back
def poll_states(c, cl, who="system"):
    n = 0
    for l in _q("SELECT * FROM sn_links WHERE conn_id=? AND kind IN ('incident','change') AND sys_id IS NOT NULL "
                "AND NOT (kind='incident' AND COALESCE(state,'') IN ('7','8')) AND NOT (kind='change' AND COALESCE(state,'') IN ('3','4')) "
                "GROUP BY sys_id ORDER BY id LIMIT 500", (c["id"],)):
        try:
            r = cl.get(l["sn_table"], l["sys_id"], fields="sys_id,number,state,approval")
            _x("UPDATE sn_links SET state=?, approval=?, number=COALESCE(?, number), last_sync=?, last_error=NULL WHERE conn_id=? AND sys_id=?",
               (r.get("state"), r.get("approval") or None, r.get("number"), now(), c["id"], l["sys_id"])); n += 1
        except snc.SNError as e:
            _x("UPDATE sn_links SET last_error=?, last_sync=? WHERE conn_id=? AND sys_id=?", (e.short()[:300], now(), c["id"], l["sys_id"]))
            if e.status == 404: slog(c, "poll", l.get("number") or "", ok=False, status=404, message="record no longer exists in ServiceNow", who=who)
            elif _fatal(e): raise
    _x("UPDATE sn_connections SET last_poll_ts=? WHERE id=?", (now(), c["id"]))
    return n


# ---------------------------------------------------------------- CMDB (one-way, dry run first)
CI_FIELDS = ("name", "serial_number", "ip_address", "model_number", "short_description")


def ci_payload(a):
    desc = " ".join(x for x in (a.get("type"), a.get("vendor")) if x)
    return {"name": (a.get("name") or f"asset-{a['id']}")[:100], "serial_number": (a.get("serial") or "")[:100], "ip_address": (a.get("ip") or "")[:64],
            "model_number": (a.get("model") or "")[:100], "short_description": f"MMIT asset #{a['id']}" + (f": {desc}" if desc else "")}


def cmdb_plan(c, cl):
    oid = c.get("org_id")
    assets = _q("SELECT id, name, type, vendor, model, serial, ip FROM assets WHERE org_id IS ? AND COALESCE(demo,0)=0 ORDER BY name COLLATE NOCASE, id LIMIT ?", (oid, MAX_CMDB))
    prefix = f"mmit-{install_key()}-asset-"
    have = {r.get("correlation_id"): r for r in cl.list(c.get("cmdb_class") or "cmdb_ci", query=f"correlation_idSTARTSWITH{prefix}",
                                                       fields="sys_id,correlation_id," + ",".join(CI_FIELDS), limit=200, max_records=MAX_CMDB * 2)}
    plan = []
    for a in assets:
        want = ci_payload(a); cur = have.get(prefix + str(a["id"]))
        if not cur: plan.append({"asset_id": a["id"], "name": want["name"], "action": "create", "changes": [f"{k}: {v}" for k, v in want.items() if v], "sys_id": None, "data": want}); continue
        diff = {k: v for k, v in want.items() if str(cur.get(k) or "") != str(v or "")}
        plan.append({"asset_id": a["id"], "name": want["name"], "action": "update" if diff else "unchanged",
                     "changes": [f"{k}: {cur.get(k) or '(empty)'} -> {v or '(empty)'}" for k, v in diff.items()], "sys_id": cur.get("sys_id"), "data": diff})
    return plan


def cmdb_push(c, cl, who):
    plan = cmdb_plan(c, cl); res = {"created": 0, "updated": 0, "unchanged": 0, "errors": 0}
    table = c.get("cmdb_class") or "cmdb_ci"
    for p in plan:
        try:
            if p["action"] == "create":
                rec = cl.create(table, {**p["data"], "correlation_id": corr("asset", p["asset_id"])}); sid = rec.get("sys_id"); res["created"] += 1
            elif p["action"] == "update":
                cl.update(table, p["sys_id"], p["data"]); sid = p["sys_id"]; res["updated"] += 1
            else:
                sid = p["sys_id"]; res["unchanged"] += 1
            _x("INSERT INTO sn_links(conn_id,org_id,kind,local_id,sn_table,sys_id,last_sync,created) VALUES(?,?,?,?,?,?,?,?) "
               "ON CONFLICT(conn_id,kind,local_id) DO UPDATE SET sys_id=excluded.sys_id, sn_table=excluded.sn_table, last_sync=excluded.last_sync, last_error=NULL",
               (c["id"], c.get("org_id"), "ci", p["asset_id"], table, sid, now(), now()))
        except snc.SNError as e:
            res["errors"] += 1; slog(c, "cmdb.push", f"asset #{p['asset_id']}", ok=False, status=e.status, message=e.short(), who=who)
            if _fatal(e): break
    slog(c, "cmdb.push", table, ok=not res["errors"], message=json.dumps(res), who=who)
    return res


# ---------------------------------------------------------------- cycle (background + Sync now)
def run_conn(c, force_poll=False, who="system"):
    out = {}
    try:
        with client_for(c) as cl:
            if c.get("incidents_on"): out["incidents"] = sync_incidents(c, cl, who)
            if c.get("changes_on"): out["changes"] = sync_changes(c, cl, who)
            due = force_poll or not c.get("last_poll_ts") or c["last_poll_ts"] <= (dt.datetime.now() - dt.timedelta(minutes=int(c.get("poll_minutes") or 15))).isoformat(sep=" ")[:19]
            if due: out["polled"] = poll_states(c, cl, who)
        _x("UPDATE sn_connections SET last_sync_ts=? WHERE id=?", (now(), c["id"]))
        _FAIL.pop(c["id"], None)
        return True, out
    except (snc.SNError, ValueError) as e:
        msg = e.short() if isinstance(e, snc.SNError) else str(e)
        n = _FAIL.get(c["id"], (0, 0))[1] + 1
        _FAIL[c["id"]] = (time.time() + min(3600, 60 * (2 ** min(n, 6))), n)     # 2, 4, 8 ... up to 60 min pause after failures
        slog(c, "sync", "", ok=False, status=getattr(e, "status", 0), message=msg, who=who)
        return False, {"error": msg}


def run_cycle():
    if not _RUN.acquire(blocking=False): return
    try:
        for c in _q("SELECT * FROM sn_connections WHERE enabled=1 ORDER BY id"):
            if _FAIL.get(c["id"], (0, 0))[0] > time.time(): continue
            if not (c.get("incidents_on") or c.get("changes_on") or _q("SELECT 1 FROM sn_links WHERE conn_id=? LIMIT 1", (c["id"],))): continue
            run_conn(c)
    except Exception:
        log.exception("servicenow cycle")
    finally:
        _RUN.release()


def tick():
    """Phase 4 scheduler hook: cheap no-op unless a connection is enabled; network work runs in its own thread."""
    try:
        if not _one("SELECT 1 x FROM sn_connections WHERE enabled=1 LIMIT 1"): return
    except Exception:
        return
    if not _RUN.locked(): threading.Thread(target=run_cycle, daemon=True, name="mmit-servicenow").start()


# ---------------------------------------------------------------- pages
def _orgs_for(u):
    from . import tenancy as ten
    out = [(0, "Platform (records with no customer)")] if u.get("is_platform_admin") else []
    ids = ten.admin_orgs(u)
    names = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    out += sorted(((i, names.get(i, f"org {i}")) for i in ids if i in names), key=lambda x: x[1].casefold())
    return out


def _authorize(u, org):
    """org: 0 = platform. -> org_id (None = platform). Tenant admin of that org or a global admin; everyone else 403."""
    from . import tenancy as ten
    try: org = int(org or 0)
    except (TypeError, ValueError): raise HTTPException(400, "Bad organization")
    oid = None if org == 0 else org
    if not ten._can(u, oid): raise HTTPException(403, "ServiceNow settings are for that customer's tenant admin or a global admin")
    return oid


def _page_guard(u):
    if not _orgs_for(u): raise HTTPException(403, "ServiceNow settings are for tenant admins and global admins")


def _view(c):
    if not c: return None
    v = {k: c.get(k) for k in c if k != "secret_enc"}
    s = secrets_of(c)
    v["has_password"], v["has_client_secret"] = bool(s.get("password")), bool(s.get("client_secret"))
    v["sevs"] = urgent_list(c)
    return v


def _counts(c):
    if not c: return {}
    r = {k: 0 for k in ("incident", "change", "ci")}
    for x in _q("SELECT kind, COUNT(DISTINCT COALESCE(sys_id, id)) n FROM sn_links WHERE conn_id=? AND sys_id IS NOT NULL GROUP BY kind", (c["id"],)): r[x["kind"]] = x["n"]
    r["open_incidents"] = (_one("SELECT COUNT(DISTINCT sys_id) n FROM sn_links WHERE conn_id=? AND kind='incident' AND sys_id IS NOT NULL AND resolved_pushed=0", (c["id"],)) or {}).get("n", 0)
    return r


def _page(request, u, org, msg="", preview=None):
    orgs = _orgs_for(u)
    oid = _authorize(u, org)
    c = get_conn(oid)
    acts = _q("SELECT ts, who, action, ref, ok, status, message FROM sn_log WHERE conn_id=? ORDER BY id DESC LIMIT 50", (c["id"],)) if c else []
    return render(request, "servicenow.html", u, orgs=orgs, org=0 if oid is None else oid, c=_view(c), counts=_counts(c), acts=acts, msg=msg, preview=preview,
                  sevs=SEVERITIES, polls=POLL_MINUTES, auth_types=AUTH_TYPES, any_host=bool(u.get("is_platform_admin")))


@router.get("/integrations/servicenow", response_class=HTMLResponse)
def sn_page(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    _page_guard(u)
    if org in ("", None):
        org = str(_orgs_for(u)[0][0])
    return _page(request, u, org, msg)


def _back(org, msg): return go(f"/integrations/servicenow?org={int(org or 0)}", msg)


@router.post("/integrations/servicenow/save")
def sn_save(u=Depends(user), org_id: str = Form("0"), enabled: str = Form(""), instance_url: str = Form(""), auth_type: str = Form("basic"),
            username: str = Form(""), password: str = Form(""), client_id: str = Form(""), client_secret: str = Form(""),
            incidents_on: str = Form(""), urgent_sevs: list[str] = Form([]), assignment_group: str = Form(""), caller_id: str = Form(""),
            close_code: str = Form("Solution provided"), changes_on: str = Form(""), cmdb_class: str = Form("cmdb_ci"), poll_minutes: str = Form("15")):
    oid = _authorize(u, org_id)
    old = get_conn(oid)
    try:
        url = snc.normalize_instance(instance_url, allow_any_host=bool(u.get("is_platform_admin")))
    except ValueError as e:
        return _back(org_id, str(e))
    auth = "oauth" if auth_type == "oauth" else "basic"
    username, client_id = username.strip()[:120], client_id.strip()[:200]
    cls = (cmdb_class or "cmdb_ci").strip().lower()
    if not CLASS_RE.match(cls): return _back(org_id, "CI class must be cmdb_ci, a cmdb_ci_* class or a custom u_* class")
    for label, v in (("Assignment group", assignment_group), ("Caller", caller_id), ("Resolution code", close_code)):
        if not REF_RE.match(v.strip()): return _back(org_id, f"{label}: letters, numbers, spaces and . @ - only")
    sevs = ",".join(s for s in SEVERITIES if s in urgent_sevs)
    try: poll = int(poll_minutes)
    except ValueError: poll = 15
    poll = poll if poll in POLL_MINUTES else 15
    sec = secrets_of(old)
    if password: sec["password"] = password
    if client_secret: sec["client_secret"] = client_secret
    if old and old.get("instance_url") != url:     # a new instance never silently reuses the old instance's secrets
        sec = {k: v for k, v in (("password", password), ("client_secret", client_secret)) if v}
    if auth == "basic" and enabled and not (username and sec.get("password")): return _back(org_id, "Basic authentication needs a user name and password before the connection can be enabled")
    if auth == "oauth" and enabled and not (client_id and sec.get("client_secret")): return _back(org_id, "OAuth needs a client ID and client secret before the connection can be enabled")
    from .. import cloud
    enc = old["secret_enc"] if (old and old.get("instance_url") == url and not password and not client_secret) else (cloud.enc(sec) if sec else None)
    inc_on, chg_on = 1 if incidents_on else 0, 1 if changes_on else 0
    max_alert = (_one("SELECT MAX(id) m FROM alerts") or {}).get("m") or 0
    max_change = (_one("SELECT MAX(id) m FROM changes") or {}).get("m") or 0
    inc_wm = old["incident_watermark"] if (old and old.get("incidents_on") and inc_on) else max_alert
    chg_wm = old["change_watermark"] if (old and old.get("changes_on") and chg_on) else max_change
    vals = (1 if enabled else 0, url, auth, username, client_id, enc, inc_on, inc_wm, sevs, assignment_group.strip(), caller_id.strip(), close_code.strip() or "Solution provided",
            chg_on, chg_wm, cls, poll, now(), u["username"])
    if old:
        _x("UPDATE sn_connections SET enabled=?, instance_url=?, auth_type=?, username=?, client_id=?, secret_enc=?, incidents_on=?, incident_watermark=?, urgent_sevs=?, assignment_group=?, caller_id=?, close_code=?, changes_on=?, change_watermark=?, cmdb_class=?, poll_minutes=?, updated=?, updated_by=? WHERE id=?", (*vals, old["id"]))
    else:
        _x("INSERT INTO sn_connections(scope_key,org_id,enabled,instance_url,auth_type,username,client_id,secret_enc,incidents_on,incident_watermark,urgent_sevs,assignment_group,caller_id,close_code,changes_on,change_watermark,cmdb_class,poll_minutes,updated,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (scope_key(oid), oid, *vals))
    _EN_CACHE[0] = 0.0
    c = get_conn(oid)
    changed = [k for k in ("enabled", "instance_url", "auth_type", "username", "client_id", "incidents_on", "urgent_sevs", "assignment_group", "caller_id",
                           "close_code", "changes_on", "cmdb_class", "poll_minutes") if not old or str(old.get(k) or "") != str(c.get(k) or "")]
    if password: changed.append("password (new value, not logged)")
    if client_secret: changed.append("client secret (new value, not logged)")
    who = "platform" if oid is None else f"org {oid}"
    audit(u, f"servicenow: connection {'created' if not old else 'updated'} for {who}: enabled={c['enabled']}, auth={auth}, incidents={inc_on}, changes={chg_on}, "
             f"class={cls}; changed: {', '.join(changed) or 'nothing'}")
    slog(c, "settings.save", ", ".join(changed)[:300] or "no change", who=u["username"])
    return _back(org_id, "ServiceNow settings saved" + ("" if c["enabled"] else " (the integration is off: nothing is sent)"))


@router.post("/integrations/servicenow/test")
def sn_test(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not c.get("instance_url"): return _back(org_id, "Save the instance URL and credentials first")
    try:
        with client_for(c, retries=1, timeout=(5.0, 15.0)) as cl:
            r = cl.ping()
            _, warn = resolve_close_code(c, cl, refresh=True)
        ok, msg = True, "Connected: the incident table is readable" + (f" (latest sample {r['sample']})" if r.get("sample") else "") + (f". {warn}" if warn else "")
        status = 200
    except snc.SNError as e:
        ok, msg, status = False, e.short(), e.status
    except ValueError as e:
        ok, msg, status = False, str(e), 0
    _x("UPDATE sn_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?", (now(), 1 if ok else 0, msg[:1000], c["id"]))
    slog(c, "test", "", ok=ok, status=status, message=msg, who=u["username"])
    audit(u, f"servicenow: test connection for {'platform' if oid is None else f'org {oid}'} -> {'ok' if ok else 'failed'} (HTTP {status})")
    return _back(org_id, ("Test passed: " if ok else "Test failed: ") + msg)


@router.post("/integrations/servicenow/sync")
def sn_sync(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    if not _RUN.acquire(timeout=60): return _back(org_id, "A sync is already running; try again in a minute")
    try: ok, out = run_conn(c, force_poll=True, who=u["username"])
    finally: _RUN.release()
    audit(u, f"servicenow: sync now for {'platform' if oid is None else f'org {oid}'} -> {'ok' if ok else 'failed'}")
    if not ok: return _back(org_id, "Sync failed: " + out.get("error", ""))
    parts = []
    if "incidents" in out: parts.append("incidents: " + ", ".join(f"{k} {v}" for k, v in out["incidents"].items()))
    if "changes" in out: parts.append("changes: " + ", ".join(f"{k} {v}" for k, v in out["changes"].items()))
    parts.append(f"states read back: {out.get('polled', 0)}")
    return _back(org_id, "Synced. " + "; ".join(parts))


@router.post("/integrations/servicenow/cmdb/preview", response_class=HTMLResponse)
def sn_cmdb_preview(request: Request, u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    try:
        with client_for(c) as cl: plan = cmdb_plan(c, cl)
    except (snc.SNError, ValueError) as e:
        return _back(org_id, "Preview failed: " + (e.short() if isinstance(e, snc.SNError) else str(e)))
    _x("UPDATE sn_connections SET last_cmdb_preview_ts=? WHERE id=?", (now(), c["id"]))
    summary = {k: sum(1 for p in plan if p["action"] == k) for k in ("create", "unchanged", "update")}
    slog(c, "cmdb.preview", c.get("cmdb_class") or "cmdb_ci", message=json.dumps(summary), who=u["username"])
    audit(u, f"servicenow: CMDB dry run for {'platform' if oid is None else f'org {oid}'}: {summary}")
    return _page(request, u, org_id, "Dry run only: nothing was sent. Review the list, then Push.", preview={"rows": plan, "summary": summary})


@router.post("/integrations/servicenow/cmdb/push")
def sn_cmdb_push(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    pv = c.get("last_cmdb_preview_ts") or ""
    if not pv or pv < (dt.datetime.now() - dt.timedelta(seconds=PREVIEW_TTL)).isoformat(sep=" ")[:19]:
        return _back(org_id, "Run the dry-run preview first (it is valid for 30 minutes)")
    try:
        with client_for(c) as cl: res = cmdb_push(c, cl, u["username"])
    except (snc.SNError, ValueError) as e:
        return _back(org_id, "Push failed: " + (e.short() if isinstance(e, snc.SNError) else str(e)))
    _x("UPDATE sn_connections SET last_cmdb_preview_ts=NULL WHERE id=?", (c["id"],))
    audit(u, f"servicenow: CMDB push to {c.get('cmdb_class')} for {'platform' if oid is None else f'org {oid}'}: {res}")
    return _back(org_id, "CMDB push done: " + ", ".join(f"{k} {v}" for k, v in res.items()))


@router.post("/integrations/servicenow/delete")
def sn_delete(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c: return _back(org_id, "Nothing to remove")
    _x("UPDATE sn_connections SET enabled=0, secret_enc=NULL, updated=?, updated_by=? WHERE id=?", (now(), u["username"], c["id"]))
    _EN_CACHE[0] = 0.0
    slog(c, "settings.disconnect", "saved secrets erased", who=u["username"])
    audit(u, f"servicenow: disconnected {'platform' if oid is None else f'org {oid}'} (integration off, saved secrets erased; links kept for history)")
    return _back(org_id, "Disconnected: the integration is off and the saved password / secret were erased")


@router.post("/changes/{cid}/servicenow")
def sn_change_send(cid: int, u=Depends(user)):
    from .. import nav as _nav
    from ..db import q
    from . import tenancy as ten
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
    ch = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)          # tenant-scoped read: other customers' changes are 404
    if not ch: raise HTTPException(404, "Change not found")
    ten.require_org_access(u, ch.get("org_id"), write=True)
    c = get_conn(ch.get("org_id"))
    if not c or not c.get("enabled"): return go(f"/changes/{cid}", "ServiceNow is not connected for this customer")
    try:
        with client_for(c) as cl:
            l = push_change(c, cl, ch, u["username"])
            if l and l.get("sys_id"):
                r = cl.get("change_request", l["sys_id"], fields="sys_id,number,state,approval")
                _x("UPDATE sn_links SET state=?, approval=?, last_sync=? WHERE id=?", (r.get("state"), r.get("approval"), now(), l["id"]))
    except (snc.SNError, ValueError) as e:
        return go(f"/changes/{cid}", "ServiceNow: " + (e.short() if isinstance(e, snc.SNError) else str(e)))
    audit(u, f"servicenow: change #{cid} sent / refreshed -> {(l or {}).get('number')}")
    return go(f"/changes/{cid}", f"ServiceNow change request {(l or {}).get('number')} is linked")


# ---------------------------------------------------------------- template helpers (Alerts view, change page)
def sn_alert_refs(rows):
    ids = [int(r["id"]) for r in (rows or []) if r.get("id")]
    if not ids: return {}
    try:
        out = {}
        id_set = set(ids)
        for l in _q("SELECT l.local_id, l.sys_id, l.number, l.state, l.last_error, c.instance_url FROM sn_links l JOIN sn_connections c ON c.id=l.conn_id "
                    "WHERE l.kind='incident' AND l.sys_id IS NOT NULL"):
            if l["local_id"] in id_set:
                out[l["local_id"]] = {"number": l["number"], "state": INC_STATE.get(l.get("state") or "", l.get("state") or ""),
                                      "url": instance_link(l, "incident", l["sys_id"]), "error": l.get("last_error")}
        return out
    except Exception:
        return {}


def sn_change_ref(c):
    """-> None when no enabled connection serves this change's customer, else {link?, can_send}."""
    try:
        conn_ = get_conn(c.get("org_id"))
        if not conn_ or not conn_.get("enabled"): return None
        l = _one("SELECT * FROM sn_links WHERE conn_id=? AND kind='change' AND local_id=?", (conn_["id"], c["id"]))
        if l and l.get("sys_id"):
            return {"number": l["number"], "state": CHG_STATE.get(l.get("state") or "", l.get("state") or ""), "approval": (l.get("approval") or "").replace("_", " "),
                    "url": instance_link(conn_, "change_request", l["sys_id"]), "last_sync": l.get("last_sync"), "error": l.get("last_error")}
        return {"number": None}
    except Exception:
        return None


JINJA = {"sn_alert_refs": sn_alert_refs, "sn_change_ref": sn_change_ref}


# ---------------------------------------------------------------------------
# Pillar 72: ServiceNow CMDB & ITSM Integration Health & Sync Auditor
# ---------------------------------------------------------------------------
def audit_servicenow_sync(org_id=None) -> dict:
    """Audit ServiceNow connection transport/auth security, broken links, and recent sync failures."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    if org_id is not None:
        conns = _safe("SELECT id, scope_key, enabled, instance_url, auth_type, secret_enc FROM sn_connections WHERE org_id=?", (org_id,))
        links = _safe("SELECT id, conn_id, kind, local_id, number, last_sync, last_error FROM sn_links WHERE org_id=?", (org_id,))
        logs = _safe("SELECT id, ts, conn_id, action, ok, status, message FROM sn_log WHERE org_id=? ORDER BY id DESC LIMIT 200", (org_id,))
    else:
        conns = _safe("SELECT id, scope_key, enabled, instance_url, auth_type, secret_enc FROM sn_connections")
        links = _safe("SELECT id, conn_id, kind, local_id, number, last_sync, last_error FROM sn_links")
        logs = _safe("SELECT id, ts, conn_id, action, ok, status, message FROM sn_log ORDER BY id DESC LIMIT 200")

    findings = []
    score = 100
    enabled_conns = 0

    for c in conns:
        if not int(c.get("enabled") or 0):
            continue
        enabled_conns += 1
        url = (c.get("instance_url") or "").strip().lower()
        if url and not url.startswith("https://"):
            score -= 25
            findings.append({
                "severity": "critical",
                "code": "SN_INSECURE_INSTANCE_URL",
                "connection": c.get("scope_key"),
                "detail": f"ServiceNow connection '{c.get('scope_key')}' uses non-HTTPS endpoint.",
                "remediation": "Require HTTPS TLS 1.2+ for all ServiceNow API endpoints.",
            })
        if (c.get("auth_type") or "").lower() == "basic":
            score -= 8
            findings.append({
                "severity": "medium",
                "code": "SN_BASIC_AUTH_ENABLED",
                "connection": c.get("scope_key"),
                "detail": f"ServiceNow connection '{c.get('scope_key')}' uses basic auth instead of OAuth 2.0.",
                "remediation": "Migrate ServiceNow integration from Basic Auth to OAuth 2.0 client credentials.",
            })
        if not (c.get("secret_enc") or "").strip():
            score -= 15
            findings.append({
                "severity": "high",
                "code": "SN_MISSING_SECRET",
                "connection": c.get("scope_key"),
                "detail": f"Enabled ServiceNow connection '{c.get('scope_key')}' has no encrypted credential stored.",
                "remediation": "Provision encrypted OAuth/API credentials or disable unused connection.",
            })

    errored_links = 0
    for lk in links:
        if (lk.get("last_error") or "").strip():
            errored_links += 1
            score -= 10
            findings.append({
                "severity": "high",
                "code": "SN_LINK_SYNC_ERROR",
                "link_id": lk.get("id"),
                "detail": f"ServiceNow link {lk.get('kind')}:{lk.get('local_id')} ({lk.get('number') or 'unnumbered'}) failed last sync: {lk.get('last_error')}",
                "remediation": "Resolve API/ACL error and re-sync failed CMDB or incident link.",
            })

    failed_logs = 0
    for lg in logs:
        if int(lg.get("ok") if lg.get("ok") is not None else 1) == 0:
            failed_logs += 1
    if failed_logs > 0:
        score -= min(24, failed_logs * 8)
        findings.append({
            "severity": "high" if failed_logs >= 3 else "medium",
            "code": "SN_RECENT_SYNC_FAILURES",
            "count": failed_logs,
            "detail": f"{failed_logs} recent ServiceNow integration log entries recorded failures.",
            "remediation": "Inspect ServiceNow integration logs and restore bidirectional sync reliability.",
        })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NIST SP 800-53 CM-8", "NIST SP 800-53 IR-6", "ITIL v4 CMDB", "SOC 2 CC7.4"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "connections": len(conns),
            "enabled_connections": enabled_conns,
            "links": len(links),
            "errored_links": errored_links,
            "recent_log_failures": failed_logs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/servicenow-sync-audit")
def api_v1_servicenow_sync_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_servicenow_sync(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# ServiceNow CMDB & ITSM Integration Health Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Connections:** {s['connections']} (Enabled: {s['enabled_connections']}) | **Links:** {s['links']} (Errored: {s['errored_links']})",
            f"- **Recent Log Failures:** {s['recent_log_failures']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
