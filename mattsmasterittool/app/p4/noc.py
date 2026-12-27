"""Monitoring Batch 1 (0.37): /alerts inbox, live /monitoring actions, /noc wallboard, interactive device charts and
metric retention.

Alerts are tenant-scoped through the normal SQL scope (alerts.org_id); every write first re-reads the alert through that
scope and then checks write access on the owning organization. Retention runs from the Phase 4 scheduler at most once an
hour: raw samples are kept MMIT_METRICS_RAW_DAYS (7), then folded into hourly averages (metrics.rollup=3600) kept to
MMIT_METRICS_KEEP_DAYS (90); older rows are deleted, so the metrics table never grows without bound."""
import datetime as dt, json, os, threading, time, logging
from urllib.parse import urlencode, quote
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, require, audit, render

router = APIRouter()
log = logging.getLogger("mmit.noc")

STAFF = ("Network", "Server", "ISSO", "Help Desk")
VIEW = ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")   # mirrors app/nav.py for /alerts and /noc
TABS = [("open", "Open"), ("acked", "Acknowledged"), ("snoozed", "Snoozed"), ("resolved", "Resolved"), ("all", "All")]
SEVERITIES = ["critical", "high", "warning", "info"]
SNOOZES = {"15m": 15, "1h": 60, "4h": 240, "24h": 1440}
RANGES = {"1h": (3600, 0), "6h": (6 * 3600, 0), "24h": (86400, 300), "7d": (7 * 86400, 1800), "30d": (30 * 86400, 7200)}   # range -> (seconds, bucket seconds; 0 = raw)
RAW_DAYS = int(os.environ.get("MMIT_METRICS_RAW_DAYS", "7") or 7)
KEEP_DAYS = int(os.environ.get("MMIT_METRICS_KEEP_DAYS", "90") or 90)
BULK_POLL_MAX = 50


def migrate():
    with conn() as c:
        ac = [r[1] for r in c.execute("PRAGMA table_info(alerts)")]
        for col, typ in (("asset_id", "INTEGER"), ("ticket_id", "INTEGER"), ("resolved_ts", "TEXT"), ("acked_by", "TEXT"), ("acked_ts", "TEXT"),
                         ("assigned_to", "TEXT"), ("snooze_until", "TEXT"), ("notes", "TEXT")):
            if col not in ac: c.execute(f"ALTER TABLE alerts ADD COLUMN {col} {typ}")
        mc = [r[1] for r in c.execute("PRAGMA table_info(metrics)")]
        if "rollup" not in mc: c.execute("ALTER TABLE metrics ADD COLUMN rollup INTEGER DEFAULT 0")
        c.execute("CREATE INDEX IF NOT EXISTS ix_metrics_asset_ts ON metrics(asset_id, ts)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts)")


def _now_s(): return now()


def _go(path, msg=""):
    return RedirectResponse(path + (("&" if "?" in path else "?") + "msg=" + quote(msg) if msg else ""), 303)


def staff(u):
    """Alert and monitoring actions: IT staff (or a global admin). Customers and auditors can look but not act."""
    require(u, *STAFF)


def state_of(a, t=None):
    t = t or _now_s()
    if a.get("resolved_ts"): return "resolved"
    if a.get("snooze_until") and a["snooze_until"] > t: return "snoozed"
    if a.get("acked_ts"): return "acked"
    return "open"


# ---------- snooze-aware delivery: wraps alerts.fire ----------
def suppressed(kind, message, asset_id=None, t=None):
    """True while an unresolved alert of the same kind for the same device (or the same message) is snoozed."""
    t = t or _now_s()
    try:
        if asset_id:
            r = q("SELECT 1 FROM alerts WHERE kind=? AND asset_id=? AND resolved_ts IS NULL AND snooze_until > ? LIMIT 1", (kind, asset_id, t))
        else:
            r = q("SELECT 1 FROM alerts WHERE kind=? AND message=? AND resolved_ts IS NULL AND snooze_until > ? LIMIT 1", (kind, message, t))
        return bool(r)
    except Exception:
        return False

from .. import alerts as _alerts
_inner_fire = _alerts.fire
def _fire(kind, severity, message, org_id=None, **kw):
    if kind not in ("DEVICE_RECOVERED",) and suppressed(kind, message, kw.get("asset_id")):
        return _alerts.owner_org(org_id)
    return _inner_fire(kind, severity, message, org_id=org_id, **kw)
_alerts.fire = _fire


# ---------- /alerts inbox ----------
def _filters(qp):
    g = lambda k: (qp.get(k) or "").strip()
    tab = g("tab") if g("tab") in dict(TABS) else "open"
    sev = g("sev") if g("sev") in SEVERITIES else ""
    try: org = int(g("org") or 0)
    except ValueError: org = 0
    return dict(tab=tab, sev=sev, kind=g("kind")[:60], org=org, q=g("q")[:100])


def inbox(qp, u):
    f = _filters(qp); t = _now_s()
    rows = q("SELECT a.*, (SELECT name FROM assets s WHERE s.id=a.asset_id) asset_name FROM alerts a ORDER BY a.id DESC LIMIT 2000")
    orgs = {}
    try:
        from . import tenancy as ten
        orgs = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name")}
    except Exception: pass
    visible_orgs = sorted({r["org_id"] for r in rows if r.get("org_id") is not None})
    kinds = sorted({r["kind"] or "" for r in rows if r.get("kind")}, key=str.casefold)
    s = f["q"].casefold()
    def keep_common(r):
        if f["sev"] and (r.get("severity") or "").lower() != f["sev"]: return False
        if f["kind"] and r.get("kind") != f["kind"]: return False
        if f["org"] and r.get("org_id") != f["org"]: return False
        if s and s not in " ".join(str(r.get(k) or "") for k in ("message", "kind", "asset_name", "assigned_to", "notes")).casefold(): return False
        return True
    base = []
    for r in rows:
        r["state"] = state_of(r, t)
        if keep_common(r): base.append(r)
    counts = {k: (len(base) if k == "all" else sum(1 for r in base if r["state"] == k)) for k, _ in TABS}
    shown = base if f["tab"] == "all" else [r for r in base if r["state"] == f["tab"]]
    for r in shown:
        r["org_name"] = orgs.get(r.get("org_id"), "Platform" if r.get("org_id") is None else f"org {r['org_id']}")
        r["note_list"] = _notes(r)
    state = {k: v for k, v in f.items() if v and k != "tab"}
    tab_url = lambda k: "/alerts?" + urlencode({**state, "tab": k})
    return dict(f=f, rows=shown[:500], total=len(shown), counts=counts, tabs=[dict(k=k, label=l, n=counts[k], url=tab_url(k)) for k, l in TABS],
                kinds=kinds, sevs=SEVERITIES, orgs=[(o, orgs.get(o, f"org {o}")) for o in visible_orgs], snoozes=list(SNOOZES),
                back="/alerts?" + urlencode({**state, "tab": f["tab"]}))


def _notes(r):
    try: return json.loads(r.get("notes") or "[]")
    except ValueError: return []


def _alert_for_write(u, aid):
    a = q("SELECT * FROM alerts WHERE id=?", (aid,), one=True)     # tenant-scoped read: other customers' alerts are 404
    if not a: raise HTTPException(404, "Alert not found")
    from . import tenancy as ten
    ten.require_org_access(u, a.get("org_id"), write=True)
    return a


def apply(u, a, action, assignee="", note="", snooze=""):
    """One alert action. Returns a short past-tense message. Writes go through raw SQL by id after the scoped read."""
    t = _now_s(); aid = a["id"]
    def upd(sql, args):
        with conn() as c: c.execute(sql, args + (aid,))
    if action == "ack":
        if a.get("resolved_ts"): return "already resolved"
        upd("UPDATE alerts SET acked_by=?, acked_ts=? WHERE id=?", (u["username"], t)); msg = "acknowledged"
    elif action == "assign":
        assignee = (assignee or "").strip()[:80]
        upd("UPDATE alerts SET assigned_to=? WHERE id=?", (assignee or None,)); msg = f"assigned to {assignee}" if assignee else "unassigned"
    elif action == "note":
        note = (note or "").strip()[:2000]
        if not note: return "note was empty"
        nl = _notes(a) + [{"ts": t, "who": u["username"], "text": note}]
        upd("UPDATE alerts SET notes=? WHERE id=?", (json.dumps(nl[-50:]),)); msg = "note added"
    elif action == "snooze":
        if snooze not in SNOOZES: return "pick 15m, 1h, 4h or 24h"
        until = (dt.datetime.now() + dt.timedelta(minutes=SNOOZES[snooze])).replace(microsecond=0).isoformat(sep=" ")
        upd("UPDATE alerts SET snooze_until=?, acked_by=COALESCE(acked_by, ?), acked_ts=COALESCE(acked_ts, ?) WHERE id=?", (until, u["username"], t)); msg = f"snoozed until {until}"
    elif action == "unsnooze":
        upd("UPDATE alerts SET snooze_until=NULL WHERE id=?", ()); msg = "snooze cleared"
    elif action == "resolve":
        if a.get("resolved_ts"): return "already resolved"
        upd("UPDATE alerts SET resolved_ts=?, snooze_until=NULL, acked_by=COALESCE(acked_by, ?), acked_ts=COALESCE(acked_ts, ?) WHERE id=?", (t, u["username"], t)); msg = "resolved"
    elif action == "reopen":
        upd("UPDATE alerts SET resolved_ts=NULL, acked_by=NULL, acked_ts=NULL, snooze_until=NULL WHERE id=?", ()); msg = "reopened"
    else:
        raise HTTPException(400, "Unknown action")
    audit(u, f"alert #{aid} {a.get('kind')}: {msg}")
    return msg


def _safe_back(back):
    return back if isinstance(back, str) and back.startswith("/alerts") and "//" not in back else "/alerts"


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    from ..main import _assignable_users
    can_act = bool(u.get("is_platform_admin") or set(STAFF) & set(u.get("group_list") or []))
    return render(request, "alerts.html", u, L=inbox(request.query_params, u), msg=msg, can_act=can_act, users=_assignable_users(u))


@router.post("/alerts/{aid}/action")
def alert_action(aid: int, u=Depends(user), action: str = Form(...), assignee: str = Form(""), note: str = Form(""), snooze: str = Form(""), back: str = Form("/alerts")):
    staff(u)
    a = _alert_for_write(u, aid)
    m = apply(u, a, action, assignee, note, snooze)
    return _go(_safe_back(back), f"Alert #{aid} {m}")


@router.post("/alerts/bulk")
async def alerts_bulk(request: Request, u=Depends(user)):
    staff(u)
    f = await request.form(); act = f.get("action", ""); back = _safe_back(f.get("back") or "/alerts")
    if act not in ("ack", "resolve", "snooze"): raise HTTPException(400, "Bulk action must be ack, resolve or snooze")
    ids = sorted({int(i) for i in f.getlist("ids") if str(i).isdigit()})[:500]
    if not ids: return _go(back, "Select at least one alert")
    n = 0; denied = 0
    for i in ids:
        try:
            a = _alert_for_write(u, i)
        except HTTPException:
            denied += 1; continue
        r = apply(u, a, act, snooze=f.get("snooze", "1h"))
        if not r.startswith("already") and not r.startswith("pick"): n += 1
    label = {"ack": "acknowledged", "resolve": "resolved", "snooze": "snoozed"}[act]
    return _go(back, f"{n} alert(s) {label}" + (f"; {denied} skipped (no access)" if denied else ""))


# ---------- /monitoring live + actions ----------
def kpis(rows):
    c = lambda s: sum(1 for r in rows if r["status"] == s)
    return dict(up=c("Up"), warn=c("Warning"), down=c("Down"), stale=c("Stale") + c("Unknown"), notmon=c("Not monitored"), total=len(rows))


def poll_one(a):
    """Poll one device now with whatever it already has: SNMPv3 and/or saved API/SSH credentials. Agents push every
    60 s and cannot be pulled, so an agent-only host returns 'agent'."""
    from .. import monitor, snmpv3, agentless
    did = []
    if snmpv3.can_poll(a):
        monitor.poll_asset(a); did.append("SNMP")
    for d in q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method IN ('api','ssh')", (a["id"],)):
        try:
            r = agentless.test(d["vendor"], d["method"], d["host"], d["port"], agentless.dec(d["creds_enc"]), bool(d["verify_tls"]))
            ex("UPDATE device_creds SET last_test=?, last_result=?, last_ok=1 WHERE id=?", (now(), json.dumps(r)[:500], d["id"]))
            monitor.record(a["id"], d["method"], {k: r.get(k) for k in ("cpu", "mem", "uptime")})
        except Exception as e:
            ex("UPDATE device_creds SET last_test=?, last_result=?, last_ok=0 WHERE id=?", (now(), f"{type(e).__name__}: {str(e)[:200]}", d["id"]))
            monitor.record(a["id"], d["method"], {"down": True, "error": str(e)[:200]})
        did.append(d["method"].upper())
    if did: return "polled via " + " + ".join(did)
    if q("SELECT 1 FROM agents WHERE asset_id=? AND revoked=0", (a["id"],)): return "agent reports on its own every 60 s"
    return "nothing to poll (no agent, SNMPv3, API or SSH)"


def _asset_for_write(u, aid):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    from . import tenancy as ten
    ten.require_org_access(u, a.get("org_id"), write=True)
    return a


def _mon_back(back):
    return back if isinstance(back, str) and back.startswith("/monitoring") and "//" not in back else "/monitoring"


@router.post("/monitoring/{aid}/poll-now")
def mon_poll_now(aid: int, u=Depends(user), back: str = Form("/monitoring")):
    staff(u)
    a = _asset_for_write(u, aid)
    if a.get("demo"): return _go(_mon_back(back), f"{a['name']}: demo device, nothing to poll")
    m = poll_one(a); audit(u, f"poll now asset {aid}: {m}")
    return _go(_mon_back(back), f"{a['name']}: {m}")


_bulk_lock = threading.Lock()
BULK = {"running": False, "done": 0, "total": 0, "who": ""}

def _bulk_worker(assets, who):
    try:
        for a in assets:
            try: poll_one(a)
            except Exception: log.exception("bulk poll %s", a.get("id"))
            BULK["done"] += 1
            time.sleep(0.2)     # rate bound: never hammer devices or the DB
    finally:
        BULK["running"] = False


METHOD_CHOICES = ["API", "SNMP", "SSH"]

def set_method(a, method):
    """Make one already-configured method the active agentless collector: enable its saved credential and pause the
    other API/SSH credentials. Never invents credentials: a device without a saved one for that method is skipped."""
    creds = {d["method"]: d for d in q("SELECT id, method, enabled FROM device_creds WHERE asset_id=?", (a["id"],))}
    m = method.lower()
    has_snmp = bool((a.get("snmp_v3") or "").strip() or a.get("snmp_cred_id") or "snmp" in creds)
    if (m == "snmp" and not has_snmp) or (m in ("api", "ssh") and m not in creds): return False
    with conn() as c:
        for k, d in creds.items():
            if k in ("api", "ssh"): c.execute("UPDATE device_creds SET enabled=? WHERE id=?", (1 if k == m else 0, d["id"]))
            if k == "snmp": c.execute("UPDATE device_creds SET enabled=1 WHERE id=?", (d["id"],))
    return True


@router.post("/monitoring/bulk")
async def mon_bulk(request: Request, u=Depends(user)):
    staff(u)
    f = await request.form(); act = f.get("action", ""); back = _mon_back(f.get("back") or "/monitoring")
    ids = sorted({int(i) for i in f.getlist("ids") if str(i).isdigit()})
    if not ids: return _go(back, "Select at least one device")
    assets, denied = [], 0
    for i in ids:
        try: assets.append(_asset_for_write(u, i))
        except HTTPException: denied += 1
    if act == "poll":
        live = [a for a in assets if not a.get("demo")][:BULK_POLL_MAX]
        with _bulk_lock:
            if BULK["running"]: return _go(back, f"A bulk poll is already running ({BULK['done']}/{BULK['total']}); try again shortly")
            BULK.update(running=True, done=0, total=len(live), who=u["username"])
        threading.Thread(target=_bulk_worker, args=(live, u["username"]), daemon=True).start()
        audit(u, f"bulk poll {len(live)} device(s): {','.join(str(a['id']) for a in live)}")
        extra = f" (limit {BULK_POLL_MAX} per run)" if len([a for a in assets if not a.get('demo')]) > BULK_POLL_MAX else ""
        return _go(back, f"Polling {len(live)} device(s) in the background{extra}" + (f"; {denied} skipped (no access)" if denied else ""))
    if act == "method":
        meth = f.get("method", "")
        if meth not in METHOD_CHOICES: return _go(back, "Pick API, SNMP or SSH")
        ok = [a for a in assets if set_method(a, meth)]
        skipped = len(assets) - len(ok)
        audit(u, f"bulk collection method {meth} on {','.join(str(a['id']) for a in ok) or 'none'}")
        return _go(back, f"{meth} is now the active collector on {len(ok)} device(s)" + (f"; {skipped} skipped: no saved {meth} credential (use Add Device)" if skipped else "")
                   + (f"; {denied} skipped (no access)" if denied else ""))
    raise HTTPException(400, "Unknown bulk action")


# ---------- /noc wallboard ----------
def noc_data():
    from .. import monlist
    rows = [monlist.derive(r) for r in q(monlist.SQL)]
    vals = {r["id"]: r for r in q("SELECT id, cpu, mem, disk FROM assets")}
    bad = [dict(r, cpu=vals.get(r["id"], {}).get("cpu"), mem=vals.get(r["id"], {}).get("mem"), disk=vals.get(r["id"], {}).get("disk"))
           for r in rows if r["status"] in ("Down", "Warning", "Stale")]
    bad.sort(key=lambda r: (monlist.STATUSES.index(r["status"]), r["hostname"].casefold()))
    t = _now_s()
    al = [dict(id=a["id"], ts=a["ts"], kind=a["kind"], severity=a["severity"], message=a["message"], state=state_of(a, t), assigned_to=a.get("assigned_to"))
          for a in q("SELECT * FROM alerts WHERE resolved_ts IS NULL ORDER BY id DESC LIMIT 200")]
    al = [a for a in al if a["state"] == "open"] + [a for a in al if a["state"] == "acked"]
    topo = {"nodes": [], "edges": []}
    try:
        from . import topo as _tp
        topo = _tp.graph()
    except Exception: pass
    live = {r["id"]: r["status"] for r in rows}
    for n in topo["nodes"]:
        if isinstance(n["id"], int): n["status"] = live.get(n["id"], "Unknown")
    if not topo["nodes"]:   # no discovered links yet: show every monitored device as an unlinked node
        topo = {"nodes": [dict(id=r["id"], name=r["hostname"], type=r["type"], status=r["status"]) for r in rows if r["status"] != "Not monitored"][:60], "edges": []}
    topo["nodes"] = topo["nodes"][:120]
    return dict(k=kpis(rows), bad=bad[:40], alerts=al[:25], open_n=sum(1 for a in al if a["state"] == "open"), as_of=t,
                topo={"nodes": topo["nodes"], "edges": [dict(s=e["s"], t=e["t"]) for e in topo["edges"]][:300]})


@router.get("/noc", response_class=HTMLResponse)
def noc(request: Request, u=Depends(user)):
    require(u, *VIEW)
    d = noc_data()
    blob = json.dumps(d, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")   # safe inside <script>
    return render(request, "noc.html", u, D=d, D_json=blob)


@router.get("/noc/data.json")
def noc_json(u=Depends(user)):
    require(u, *VIEW)
    return JSONResponse(noc_data(), headers={"Cache-Control": "no-store"})


# ---------- device charts ----------
def series(aid, rng, t=None):
    secs, bucket = RANGES[rng]
    end = t or dt.datetime.now().replace(microsecond=0)
    start = (end - dt.timedelta(seconds=secs)).isoformat(sep=" ")
    if not bucket:
        rows = q("SELECT ts, cpu, mem, disk FROM metrics WHERE asset_id=? AND ts>=? ORDER BY ts", (aid, start))
    else:
        b = int(bucket)
        rows = q("""SELECT datetime((CAST(strftime('%s', ts) AS INTEGER) / ?) * ?, 'unixepoch') ts,
                    ROUND(AVG(cpu),1) cpu, ROUND(AVG(mem),1) mem, ROUND(AVG(disk),1) disk FROM metrics WHERE asset_id=? AND ts>=?
                    GROUP BY 1 ORDER BY 1""", (b, b, aid, start))
    pts = [dict(t=str(r["ts"])[:19], cpu=r["cpu"], mem=r["mem"], disk=r["disk"]) for r in rows]
    return dict(asset_id=aid, range=rng, bucket_s=bucket, start=start, end=end.isoformat(sep=" "), points=pts)


@router.get("/api/assets/{aid}/metrics")
def asset_metrics(aid: int, range: str = "24h", u=Depends(user)):
    if range not in RANGES: raise HTTPException(400, "range must be one of " + ", ".join(RANGES))
    if not q("SELECT id FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404, "Asset not found")
    return JSONResponse(series(aid, range), headers={"Cache-Control": "no-store"})


# ---------- metric retention ----------
def retention(now_dt=None, raw_days=None, keep_days=None):
    """Fold raw samples older than raw_days into hourly averages, delete everything older than keep_days.
    Idempotent: hourly rows (rollup=3600) are never re-folded. Returns counts for tests and the audit trail."""
    n = now_dt or dt.datetime.now()
    raw_cut = (n - dt.timedelta(days=raw_days or RAW_DAYS)).replace(microsecond=0).isoformat(sep=" ")
    keep_cut = (n - dt.timedelta(days=keep_days or KEEP_DAYS)).replace(microsecond=0).isoformat(sep=" ")
    with conn() as c:
        dropped = c.execute("DELETE FROM metrics WHERE ts < ?", (keep_cut,)).rowcount
        before = c.execute("SELECT COUNT(*) FROM metrics WHERE COALESCE(rollup,0)=0 AND ts < ?", (raw_cut,)).fetchone()[0]
        made = 0
        if before:
            made = c.execute("""INSERT INTO metrics(asset_id, ts, source, cpu, mem, disk, raw, rollup)
                SELECT asset_id, substr(ts,1,13)||':00:00', source, ROUND(AVG(cpu),2), ROUND(AVG(mem),2), ROUND(AVG(disk),2),
                       json_object('rollup','1h','n',COUNT(*),'max_cpu',MAX(cpu),'max_mem',MAX(mem),'max_disk',MAX(disk)), 3600
                FROM metrics WHERE COALESCE(rollup,0)=0 AND ts < ? GROUP BY asset_id, source, substr(ts,1,13)""", (raw_cut,)).rowcount
            c.execute("DELETE FROM metrics WHERE COALESCE(rollup,0)=0 AND ts < ?", (raw_cut,))
    return dict(dropped=dropped, folded=before, hourly=made, raw_cut=raw_cut, keep_cut=keep_cut)


_last = {"t": 0.0}
def tick():
    if time.time() - _last["t"] < 3600: return
    _last["t"] = time.time()
    try:
        r = retention()
        if r["dropped"] or r["folded"]:
            ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"metric retention: {r['folded']} raw samples -> {r['hourly']} hourly, {r['dropped']} expired rows removed"))
    except Exception:
        log.exception("metric retention")

JINJA = {}
