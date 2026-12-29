"""Monitoring Batch 2: per-interface SNMP stats + 95th percentile, editable threshold rules, direct DEVICE_DOWN paging,
maintenance windows, parent-child dependency suppression, opt-in IPsec tunnel polling/alerting, saved list views and
per-team notification routing.

Engine logic (suppression, routing, thresholds) reads with tenancy.q_raw because it runs for every tenant from background
jobs; every HTTP route reads through the tenant-scoped q() and checks write access on the owning organization."""
import datetime as dt, json, math, os, threading, time, logging
from urllib.parse import quote
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, require, audit, render
from . import tenancy as ten

router = APIRouter()
log = logging.getLogger("mmit.monv2")
STAFF = ("Network", "Server", "ISSO", "Help Desk")
VIEW = ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")

SCHEMA = """
CREATE TABLE IF NOT EXISTS iface_stats(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, if_index INTEGER, name TEXT, descr TEXT, alias TEXT,
  admin TEXT, oper TEXT, speed_bps INTEGER, in_octets INTEGER, out_octets INTEGER, in_bps REAL, out_bps REAL, in_util REAL, out_util REAL,
  in_err INTEGER, out_err INTEGER, in_disc INTEGER, out_disc INTEGER, err_d INTEGER, disc_d INTEGER, rollup INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_iface_asset_ts ON iface_stats(asset_id, ts);
CREATE TABLE IF NOT EXISTS mon_thresholds(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER, metric TEXT NOT NULL, warn REAL, crit REAL,
  consecutive INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, page INTEGER DEFAULT 0, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS maint_windows(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, scope TEXT DEFAULT 'devices', asset_ids TEXT, start TEXT, end TEXT,
  recur TEXT DEFAULT 'none', enabled INTEGER DEFAULT 1, reason TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS alert_suppressions(id INTEGER PRIMARY KEY, ts TEXT, org_id INTEGER, asset_id INTEGER, kind TEXT, severity TEXT, message TEXT,
  reason TEXT, window_id INTEGER, parent_id INTEGER);
CREATE TABLE IF NOT EXISTS saved_views(id INTEGER PRIMARY KEY, page TEXT, name TEXT, query TEXT, owner TEXT, shared INTEGER DEFAULT 0, org_id INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS notify_routes(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, match_team TEXT, match_kind TEXT, min_severity TEXT,
  target_type TEXT, target TEXT, enabled INTEGER DEFAULT 1, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS notify_route_log(id INTEGER PRIMARY KEY, ts TEXT, route_id INTEGER, org_id INTEGER, kind TEXT, message TEXT, result TEXT);
"""

METRICS = {"cpu": "CPU %", "device_down": "Device down", "disk": "Disk %", "if_errors": "Interface errors per poll",
           "if_util": "Interface utilization %", "mem": "Memory %"}          # labels alphabetical
DEFAULTS = {"cpu": (90, 95, 1), "mem": (90, 95, 1), "disk": (90, 95, 1), "if_util": (80, 95, 2), "if_errors": (10, 100, 1), "device_down": (None, None, 3)}
SEV_RANK = {"info": 0, "warning": 1, "high": 2, "critical": 3}
SEVERITIES = ["critical", "high", "info", "warning"]
TARGET_TYPES = ["email", "oncall", "webhook"]
VIEW_PAGES = ("/alerts", "/assets", "/monitoring")
RECUR = ["daily", "none", "weekly"]
IF_RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
RAW_DAYS = int(os.environ.get("MMIT_METRICS_RAW_DAYS", "7") or 7)
KEEP_DAYS = int(os.environ.get("MMIT_METRICS_KEEP_DAYS", "90") or 90)


_RULE_FIELDS = ("warn", "crit", "consecutive", "enabled", "page")


def _rule_key(r):
    """User-edited rules take precedence over system defaults; the most recent edit wins."""
    system = r["who"] == "system"
    return (not system, "" if system else str(r["ts"] or ""), r["id"])


def _preferred(rows):
    rows = [dict(r) for r in rows]
    return max(rows, key=_rule_key) if rows else None


def _duplicate_thresholds(c):
    groups = {}
    for r in c.execute("SELECT * FROM mon_thresholds ORDER BY id").fetchall():
        d = dict(r)
        groups.setdefault((d["metric"], d["org_id"], d["asset_id"]), []).append(d)
    removed, changed, affected = [], [], 0
    for rows in groups.values():
        if len(rows) < 2: continue
        affected += 1
        keep = _preferred(rows)
        for r in rows:
            if r["id"] == keep["id"]: continue
            removed.append(r)
            if r["who"] != "system" and any(r[f] != keep[f] for f in _RULE_FIELDS):
                changed.append(dict(r, kept_id=keep["id"]))
    return removed, changed, affected


def _cleanup_duplicate_thresholds():
    """Remove duplicate rules within each metric, organization and asset scope, auditing in the same transaction."""
    from .. import auditrec
    with conn() as c:
        removed, changed, affected = _duplicate_thresholds(c)
        if not removed: return 0
        # Acquire the write lock, then recompute so a concurrent edit or adoption cannot be lost.
        c.execute("UPDATE mon_thresholds SET id=id WHERE id=?", (removed[0]["id"],))
        removed, changed, affected = _duplicate_thresholds(c)
        if not removed: return 0
        action = f"monitoring threshold cleanup removed {len(removed)} duplicate rules from {affected} metric scopes"
        if changed:
            action += "; removed user-edited rules that differed: " + json.dumps(changed, sort_keys=True, separators=(",", ":"), default=str)
        et, oc, _ = auditrec.classify(action, "system")
        c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip,session_hash,target) VALUES(?,?,?,?,?,?,?,?)",
                  (now(), "system", action, et, oc, "", "", "mon_thresholds"))
        for r in removed:
            oid, aid = r["org_id"], r["asset_id"]
            base = (r["id"], r["metric"])
            if oid is None and aid is None:
                c.execute("DELETE FROM mon_thresholds WHERE id=? AND metric=? AND org_id IS NULL AND asset_id IS NULL", base)
            elif oid is None:
                c.execute("DELETE FROM mon_thresholds WHERE id=? AND metric=? AND org_id IS NULL AND asset_id=?", base + (aid,))
            elif aid is None:
                c.execute("DELETE FROM mon_thresholds WHERE id=? AND metric=? AND org_id=? AND asset_id IS NULL", base + (oid,))
            else:
                c.execute("DELETE FROM mon_thresholds WHERE id=? AND metric=? AND org_id=? AND asset_id=?", base + (oid, aid))
    return len(removed)


def _has_adopted_defaults(c):
    """Single-team adoption moves global defaults into the default organization so its members can see and edit them."""
    st = c.execute("SELECT v FROM settings WHERE k=?", ("default_org_id",)).fetchone()
    if not st or not str(st[0] or "").isdigit(): return False
    did = int(st[0])
    orgs = c.execute("SELECT id FROM orgs").fetchall()
    # Adding another organization stops adoption, so multi-tenant installs still get one set of global defaults.
    if len(orgs) != 1 or orgs[0][0] != did: return False
    return bool(c.execute("SELECT 1 FROM mon_thresholds WHERE org_id=? AND asset_id IS NULL LIMIT 1", (did,)).fetchone())


def migrate():
    ten._ensure_col("assets", "parent_asset_id", "INTEGER")
    ten._ensure_col("ipsec_tunnels", "monitor", "INTEGER DEFAULT 0")
    ten._ensure_col("ipsec_tunnels", "monitor_status", "TEXT")
    ten._ensure_col("alerts", "repeat_count", "INTEGER DEFAULT 0")
    with conn() as c:   # device down: default is 3 consecutive failed polls (was 1, so one missed poll raised DEVICE_DOWN)
        c.execute("UPDATE mon_thresholds SET consecutive=3 WHERE metric='device_down' AND org_id IS NULL AND asset_id IS NULL AND who='system' AND consecutive=1")
    _cleanup_duplicate_thresholds()
    with conn() as c:
        if not c.execute("SELECT 1 FROM mon_thresholds WHERE org_id IS NULL AND asset_id IS NULL LIMIT 1").fetchone() and not _has_adopted_defaults(c):
            for m, (w, cr, n) in sorted(DEFAULTS.items()):
                c.execute("INSERT INTO mon_thresholds(metric, warn, crit, consecutive, enabled, page, who, ts) VALUES(?,?,?,?,1,?,'system',?)",
                          (m, w, cr, n, 1 if m == "device_down" else 0, now()))


def _go(path, msg=""):
    return RedirectResponse(path + (("&" if "?" in path else "?") + "msg=" + quote(msg) if msg else ""), 303)

def staff(u): require(u, *STAFF)
def raw(sql, args=()): return ten.q_raw(sql, args)


# ---------- threshold rules ----------
def rule_for(a, metric):
    """Most specific enabled-or-disabled rule wins: device > customer > global > built-in default."""
    oid = a.get("org_id")
    _rule_queries = [
        ("SELECT * FROM mon_thresholds WHERE metric=? AND asset_id=?", (metric, a.get("id"))),
    ]
    if oid is not None:
        _rule_queries.append(("SELECT * FROM mon_thresholds WHERE metric=? AND asset_id IS NULL AND org_id=?", (metric, oid)))
    _rule_queries.append(("SELECT * FROM mon_thresholds WHERE metric=? AND asset_id IS NULL AND org_id IS NULL", (metric,)))
    for qsql, qargs in _rule_queries:
        r = _preferred(raw(qsql, qargs))
        if r: return r
    w, c, n = DEFAULTS[metric]
    return dict(metric=metric, warn=w, crit=c, consecutive=n, enabled=1, page=1 if metric == "device_down" else 0, id=None)


_RECENT_SQL = {
    "cpu": "SELECT cpu FROM metrics WHERE asset_id=? AND COALESCE(rollup,0)=0 ORDER BY id DESC LIMIT ?",
    "mem": "SELECT mem FROM metrics WHERE asset_id=? AND COALESCE(rollup,0)=0 ORDER BY id DESC LIMIT ?",
    "disk": "SELECT disk FROM metrics WHERE asset_id=? AND COALESCE(rollup,0)=0 ORDER BY id DESC LIMIT ?",
}

def _recent(aid, col, n):
    return [r[col] for r in raw(_RECENT_SQL[col], (aid, n))]


def breaches(a, data):
    """[(metric, level, value, rule)] for CPU/memory/disk, honouring consecutive polls (current sample + previous ones)."""
    out = []
    for m in ("cpu", "mem", "disk"):
        v = data.get(m)
        if v is None: continue
        r = rule_for(a, m)
        if not r.get("enabled"): continue
        n = max(1, int(r.get("consecutive") or 1))
        prev = [x for x in _recent(a["id"], m, n - 1)] if n > 1 else []
        series = [v] + prev
        if len(series) < n or any(x is None for x in series): continue
        for lvl in ("crit", "warn"):
            if r.get(lvl) is not None and all(x >= float(r[lvl]) for x in series):
                out.append((m, lvl, v, r)); break
    return out


def down_confirmed(a, data):
    """device_down rule: DOWN only after N consecutive failed polls (previous failures are in metrics.raw)."""
    r = rule_for(a, "device_down")
    n = max(1, int(r.get("consecutive") or 1))
    if n == 1 and r.get("id") is None: n = 3   # built-in default: 3 consecutive missed polls
    if n == 1: return True
    # count back over this device's poll results; login failures / unreadable replies are skipped (neither a miss nor a success)
    prev = raw("SELECT raw FROM metrics WHERE asset_id=? AND COALESCE(rollup,0)=0 ORDER BY id DESC LIMIT ?", (a["id"], 4 * n))
    seen = 0
    for x in prev:
        try: d = json.loads(x["raw"] or "{}")
        except ValueError: d = {}
        if d.get("snmp_error"): continue
        if not d.get("down"): return False
        seen += 1
        if seen >= n - 1: return True
    return False


def describe(a, br):
    return f"{a['name']}: " + "; ".join(f"{METRICS[m]} {v:.0f} >= {lvl} {float(r[lvl]):.0f}" + (f" ({r['consecutive']} consecutive polls)" if int(r.get('consecutive') or 1) > 1 else "")
                                       for m, lvl, v, r in br)


# ---------- maintenance windows + dependency suppression ----------
def _active(w, t):
    try:
        s, e = dt.datetime.fromisoformat(w["start"]), dt.datetime.fromisoformat(w["end"])
    except (TypeError, ValueError): return False
    if e <= s: return False
    rec = w.get("recur") or "none"
    if rec == "none": return s <= t < e
    if t < s: return False
    period = dt.timedelta(days=1 if rec == "daily" else 7)
    k = (t - s) // period
    st = s + k * period
    return st <= t < st + (e - s)


def window_for(org_id, asset_id, t=None):
    t = t or dt.datetime.now()
    for w in raw("SELECT * FROM maint_windows WHERE enabled=1 ORDER BY id"):
        if not _active(w, t): continue
        sc = w.get("scope") or "devices"
        if sc == "global" and w.get("org_id") is None: return w
        if sc == "customer" and w.get("org_id") is not None and org_id is not None and int(org_id) == int(w["org_id"]): return w
        if sc == "devices" and asset_id and str(asset_id) in [x.strip() for x in (w.get("asset_ids") or "").split(",")]: return w
    return None


def down_parent(asset_id):
    """Nearest ancestor (parent_asset_id chain, loop-safe) that is DOWN, or None."""
    seen = set(); cur = asset_id
    while cur and cur not in seen:
        seen.add(cur)
        r = raw("SELECT parent_asset_id FROM assets WHERE id=?", (cur,))
        pid = r[0]["parent_asset_id"] if r else None
        if not pid: return None
        p = raw("SELECT id, name, status FROM assets WHERE id=?", (pid,))
        if p and (p[0]["status"] or "") == "down": return p[0]
        cur = pid
    return None


def _log_supp(kind, severity, message, oid, asset_id, reason, wid=None, pid=None):
    ex("INSERT INTO alert_suppressions(ts, org_id, asset_id, kind, severity, message, reason, window_id, parent_id) VALUES(?,?,?,?,?,?,?,?,?)",
       (now(), oid, asset_id, kind, severity, (message or "")[:500], reason, wid, pid))
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"alert suppressed ({reason}): {kind} {(message or '')[:120]}"))


# ---------- routing + paging ----------
def team_of(asset_id):
    if not asset_id: return ""
    r = raw("SELECT owner_group FROM assets WHERE id=?", (asset_id,))
    return (r[0]["owner_group"] or "").strip() if r else ""


def routes_for(kind, severity, oid, asset_id):
    team = team_of(asset_id).casefold(); out = []
    for r in raw("SELECT * FROM notify_routes WHERE enabled=1 ORDER BY id"):
        if r["org_id"] is not None:
            if oid is None or int(oid) != int(r["org_id"]): continue     # tenant routes only see their own customer's alerts
        if r.get("match_kind") and r["match_kind"] != kind: continue
        if r.get("match_team") and r["match_team"].strip().casefold() != team: continue
        if r.get("min_severity") and SEV_RANK.get((severity or "").lower(), 0) < SEV_RANK.get(r["min_severity"], 0): continue
        out.append(r)
    return out


def _deliver_route(r, kind, severity, message, oid, asset_id):
    payload = {"source": "mmit", "type": "alert", "kind": kind, "severity": severity, "message": message, "org_id": oid, "asset_id": asset_id,
               "team": team_of(asset_id), "route": r["name"], "time": now()}
    try:
        if r["target_type"] == "webhook":
            import httpx
            res = f"HTTP {httpx.post(r['target'], json=payload, timeout=5).status_code}"
        elif r["target_type"] == "email":
            from . import oncall
            res = oncall._email(r["target"], f"[MMIT {severity}] {kind}: {message[:80]}", message)
        elif r["target_type"] == "oncall":
            from . import oncall
            pid = oncall.trigger(f"{kind}: {message[:150]}", message, severity="Critical" if severity == "critical" else "High", source="alert-route",
                                 group=r["target"] or None, dedup=f"route-{r['id']}-{kind}-{asset_id or message[:60]}", org_id=oid)
            res = f"page #{pid}"
        else: res = "unknown target"
    except Exception as e:
        res = f"FAILED {type(e).__name__}"
    ex("INSERT INTO notify_route_log(ts, route_id, org_id, kind, message, result) VALUES(?,?,?,?,?,?)", (now(), r["id"], oid, kind, message[:300], res))
    return res


def page_device_down(a_id, message, oid):
    a = raw("SELECT * FROM assets WHERE id=?", (a_id,))
    if not a: return None
    r = rule_for(a[0], "device_down")
    if not (r.get("enabled") and r.get("page")): return None
    from . import oncall
    pid = oncall.trigger(f"DEVICE_DOWN: {a[0]['name']}", message, severity="Critical", source="monitoring", group=team_of(a_id) or None,
                         dedup=f"device-down-{a_id}", org_id=oid)
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"DEVICE_DOWN page #{pid} for asset {a_id}"))
    return pid


def resolve_down_page(a_id, oid):
    try:
        from . import oncall
        _p_rows = (raw("SELECT id FROM pages WHERE dedup=? AND status!='Resolved' AND org_id IS NULL", (f"device-down-{a_id}",))
                   if oid is None else raw("SELECT id FROM pages WHERE dedup=? AND status!='Resolved' AND org_id=?", (f"device-down-{a_id}", oid)))
        for p in _p_rows:
            oncall.resolve(p["id"], "monitoring", via="device recovered")
    except Exception: log.exception("resolve page")


from .. import alerts as _alerts
_inner_fire = _alerts.fire
def _fire(kind, severity, message, org_id=None, asset_id=None, **kw):
    if org_id in (None, "") and asset_id:      # a device's alert belongs to the device's customer (background polls have no session scope)
        r = raw("SELECT org_id FROM assets WHERE id=?", (asset_id,))
        if r and r[0]["org_id"] is not None: org_id = r[0]["org_id"]
    oid = _alerts.owner_org(org_id)
    if asset_id and kind in ("DEVICE_DOWN", "DEVICE_WARN", "IPSEC_TUNNEL_DOWN", "SNMP_UNREACHABLE"):
        p = down_parent(asset_id)
        if p:
            _log_supp(kind, severity, message, oid, asset_id, f"parent {p['name']} is down", pid=p["id"]); return oid
    w = window_for(oid, asset_id)
    if w:
        _log_supp(kind, severity, message, oid, asset_id, f"maintenance window '{w['name']}'", wid=w["id"]); return oid
    before = (raw("SELECT MAX(id) m FROM alerts") or [{"m": 0}])[0]["m"] or 0
    res = _inner_fire(kind, severity, message, org_id=org_id, asset_id=asset_id, **kw)
    if not raw("SELECT 1 FROM alerts WHERE id>? AND kind=? AND message=? LIMIT 1", (before, kind, message)): return res   # deduped / snoozed
    rs = routes_for(kind, severity, oid, asset_id)
    if rs: threading.Thread(target=lambda: [_deliver_route(r, kind, severity, message, oid, asset_id) for r in rs], daemon=True).start()
    if kind == "DEVICE_DOWN" and asset_id:
        try: page_device_down(asset_id, message, oid)
        except Exception: log.exception("device down page")
    if kind == "DEVICE_RECOVERED" and asset_id: resolve_down_page(asset_id, oid)
    return res
_alerts.fire = _fire


# ---------- interfaces ----------
def _delta(cur, prev, hc):
    if cur is None or prev is None: return None
    d = cur - prev
    if d < 0: d += 2 ** (64 if hc else 32)
    return d


def ingest_ifaces(asset_id, ifaces, t=None):
    """ifaces: {index: {name, descr, alias, admin, oper, speed, in_octets, out_octets, hc, in_err, out_err, in_disc, out_disc}}.
    Utilization = octet delta * 8 / (elapsed * speed). Returns rows written."""
    t = t or dt.datetime.now().replace(microsecond=0); ts = t.isoformat(sep=" "); n = 0
    for idx, f in sorted(ifaces.items()):
        prev = raw("SELECT * FROM iface_stats WHERE asset_id=? AND if_index=? AND COALESCE(rollup,0)=0 ORDER BY ts DESC, id DESC LIMIT 1", (asset_id, int(idx)))
        p = prev[0] if prev else None
        ib = ob = iu = ou = errd = discd = None
        if p:
            secs = (t - dt.datetime.fromisoformat(p["ts"])).total_seconds()
            if secs > 0:
                hc = bool(f.get("hc"))
                di, do = _delta(f.get("in_octets"), p["in_octets"], hc), _delta(f.get("out_octets"), p["out_octets"], hc)
                if di is not None: ib = di * 8 / secs
                if do is not None: ob = do * 8 / secs
                sp = f.get("speed") or 0
                if sp:
                    iu = round(min(100.0, ib * 100 / sp), 2) if ib is not None else None
                    ou = round(min(100.0, ob * 100 / sp), 2) if ob is not None else None
                e = [_delta(f.get(k), p[k], False) for k in ("in_err", "out_err")]; ds = [_delta(f.get(k), p[k], False) for k in ("in_disc", "out_disc")]
                errd = sum(x for x in e if x is not None) if any(x is not None for x in e) else None
                discd = sum(x for x in ds if x is not None) if any(x is not None for x in ds) else None
        ex("""INSERT INTO iface_stats(asset_id, ts, if_index, name, descr, alias, admin, oper, speed_bps, in_octets, out_octets, in_bps, out_bps, in_util, out_util,
              in_err, out_err, in_disc, out_disc, err_d, disc_d) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
           (asset_id, ts, int(idx), f.get("name"), f.get("descr"), f.get("alias"), f.get("admin"), f.get("oper"), f.get("speed"), f.get("in_octets"), f.get("out_octets"),
            ib, ob, iu, ou, f.get("in_err"), f.get("out_err"), f.get("in_disc"), f.get("out_disc"), errd, discd))
        n += 1
    return n


def iface_breaches(a):
    """Latest interface samples vs if_util / if_errors rules -> list of text."""
    out = []
    for m, if_sql in (
        ("if_util", "SELECT MAX(COALESCE(in_util,0), COALESCE(out_util,0)) v FROM iface_stats WHERE asset_id=? AND if_index=? AND COALESCE(rollup,0)=0 ORDER BY ts DESC, id DESC LIMIT ?"),
        ("if_errors", "SELECT err_d v FROM iface_stats WHERE asset_id=? AND if_index=? AND COALESCE(rollup,0)=0 ORDER BY ts DESC, id DESC LIMIT ?"),
    ):
        r = rule_for(a, m)
        if not r.get("enabled") or r.get("warn") is None: continue
        n = max(1, int(r.get("consecutive") or 1))
        for i in raw("SELECT DISTINCT if_index, name FROM iface_stats WHERE asset_id=? AND COALESCE(rollup,0)=0", (a["id"],)):
            vals = [x["v"] for x in raw(if_sql, (a["id"], i["if_index"], n))]
            if len(vals) < n or any(v is None for v in vals): continue
            lvl = "crit" if r.get("crit") is not None and all(v >= float(r["crit"]) for v in vals) else "warn" if all(v >= float(r["warn"]) for v in vals) else None
            if lvl: out.append((lvl, f"{i['name'] or i['if_index']} {METRICS[m]} {vals[0]:.0f} >= {lvl} {float(r[lvl]):.0f}"))
    return out


def p95(vals):
    v = sorted(x for x in vals if x is not None)
    if not v: return None
    return v[max(0, math.ceil(0.95 * len(v)) - 1)]


def iface_table(aid, rng="24h", t=None):
    if rng not in IF_RANGES: rng = "24h"
    end = t or dt.datetime.now().replace(microsecond=0)
    start = (end - dt.timedelta(seconds=IF_RANGES[rng])).isoformat(sep=" ")
    rows = q("SELECT * FROM iface_stats WHERE asset_id=? AND ts>=? ORDER BY if_index, ts", (aid, start))
    by = {}
    for r in rows: by.setdefault(r["if_index"], []).append(r)
    out = []
    for idx, rs in by.items():
        last = rs[-1]
        pi, po = p95([r["in_util"] for r in rs]), p95([r["out_util"] for r in rs])
        out.append(dict(index=idx, name=last["name"] or last["descr"] or f"if{idx}", descr=last["descr"] or "", alias=last["alias"] or "", admin=last["admin"] or "",
                        oper=last["oper"] or "", speed_bps=last["speed_bps"], speed=fmt_speed(last["speed_bps"]), in_util=last["in_util"], out_util=last["out_util"],
                        util=None if last["in_util"] is None and last["out_util"] is None else max(last["in_util"] or 0, last["out_util"] or 0),
                        p95_in=pi, p95_out=po, p95=None if pi is None and po is None else max(pi or 0, po or 0),
                        errors=sum(r["err_d"] or 0 for r in rs), discards=sum(r["disc_d"] or 0 for r in rs), samples=len(rs), last_ts=last["ts"]))
    out.sort(key=lambda r: (r["name"].casefold(), r["index"]))
    return dict(asset_id=aid, range=rng, start=start, end=end.isoformat(sep=" "), interfaces=out)


def fmt_speed(bps):
    if not bps: return "—"
    for u, d in (("Gbps", 1e9), ("Mbps", 1e6), ("Kbps", 1e3)):
        if bps >= d: return f"{bps / d:g} {u}"
    return f"{bps} bps"


@router.get("/api/assets/{aid}/interfaces")
def api_ifaces(aid: int, range: str = "24h", u=Depends(user)):
    if range not in IF_RANGES: raise HTTPException(400, "range must be one of " + ", ".join(IF_RANGES))
    if not q("SELECT id FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404, "Asset not found")
    return JSONResponse(iface_table(aid, range), headers={"Cache-Control": "no-store"})


def retention(now_dt=None, raw_days=None, keep_days=None):
    n = now_dt or dt.datetime.now()
    raw_cut = (n - dt.timedelta(days=raw_days or RAW_DAYS)).replace(microsecond=0).isoformat(sep=" ")
    keep_cut = (n - dt.timedelta(days=keep_days or KEEP_DAYS)).replace(microsecond=0).isoformat(sep=" ")
    with conn() as c:
        dropped = c.execute("DELETE FROM iface_stats WHERE ts < ?", (keep_cut,)).rowcount
        folded = c.execute("SELECT COUNT(*) FROM iface_stats WHERE COALESCE(rollup,0)=0 AND ts < ?", (raw_cut,)).fetchone()[0]
        made = 0
        if folded:
            made = c.execute("""INSERT INTO iface_stats(asset_id, ts, if_index, name, descr, alias, admin, oper, speed_bps, in_bps, out_bps, in_util, out_util, err_d, disc_d, rollup)
                SELECT asset_id, substr(ts,1,13)||':00:00', if_index, MAX(name), MAX(descr), MAX(alias), MAX(admin), MAX(oper), MAX(speed_bps), AVG(in_bps), AVG(out_bps),
                       ROUND(AVG(in_util),2), ROUND(AVG(out_util),2), SUM(err_d), SUM(disc_d), 3600
                FROM iface_stats WHERE COALESCE(rollup,0)=0 AND ts < ? GROUP BY asset_id, if_index, substr(ts,1,13)""", (raw_cut,)).rowcount
            c.execute("DELETE FROM iface_stats WHERE COALESCE(rollup,0)=0 AND ts < ?", (raw_cut,))
    return dict(dropped=dropped, folded=folded, hourly=made)


# ---------- IPsec opt-in polling ----------
def _setting(k, d=""):
    r = raw("SELECT v FROM settings WHERE k=?", (k,)); return r[0]["v"] if r and r[0]["v"] is not None else d

def _setset(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


def tunnel_is_down(status, detail_list):
    if status == "Down": return True
    if status == "Unknown":   # positive evidence of absence only; permission / connection errors never count
        return any((d.get("detail") or "").startswith(("no SA", "no IKE SA")) for d in detail_list)
    return False


def poll_tunnel(t, checker=None):
    """Check one tunnel read-only and fire/resolve alerts on Up <-> Down transitions. Returns new monitor state."""
    from . import ipsec, ipsecgen as G
    check = checker or ipsec.check_side
    names = ipsec._names(t); res = []
    a = raw("SELECT * FROM assets WHERE id=?", (t["asset_id"],)) if t.get("asset_id") else []
    if a: res.append({"side": "A", "device": a[0]["name"], **dict(zip(("status", "detail"), check(a[0], (t.get("peer_ip") or "").strip(), names)))})
    if t.get("mode") == "managed" and t.get("b_asset_id"):
        b = raw("SELECT * FROM assets WHERE id=?", (t["b_asset_id"],))
        if b: res.append({"side": "B", "device": b[0]["name"], **dict(zip(("status", "detail"), check(b[0], (t.get("local_ip") or "").strip(), names)))})
    st = G.overall([(r["status"], r["detail"]) for r in res]) if res else "Unknown"
    state = "Down" if tunnel_is_down(st, res) else "Up" if st == "Up" else "Unknown"
    prev = t.get("monitor_status")
    ex("UPDATE ipsec_tunnels SET last_status=?, last_status_detail=?, last_checked=?, monitor_status=? WHERE id=?", (st, json.dumps(res), now(), state, t["id"]))
    if state == "Down" and prev != "Down":
        _alerts.fire("IPSEC_TUNNEL_DOWN", "high", f"IPsec tunnel {t['name']} is down: " + "; ".join(f"{r['device']}: {r['detail']}" for r in res)[:300],
                     org_id=t.get("org_id"), asset_id=t.get("asset_id"))
    elif state == "Up" and prev == "Down":
        ex("UPDATE alerts SET resolved_ts=? WHERE kind='IPSEC_TUNNEL_DOWN' AND resolved_ts IS NULL AND message LIKE ?", (now(), f"IPsec tunnel {t['name']} is down%"))
        _alerts.fire("IPSEC_TUNNEL_UP", "info", f"IPsec tunnel {t['name']} recovered", org_id=t.get("org_id"), asset_id=t.get("asset_id"))
    return state


_ip_last = {"t": 0.0}
def ipsec_tick(force=False):
    mins = max(1, int(_setting("ipsec_poll_minutes", "5") or 5))
    if not force and time.time() - _ip_last["t"] < mins * 60: return 0
    _ip_last["t"] = time.time()
    allon = _setting("ipsec_poll_all", "0") == "1"
    n = 0
    for t in raw("SELECT * FROM ipsec_tunnels WHERE COALESCE(status,'') NOT IN ('Decommissioned','Planning')"):
        if allon or t.get("monitor"):
            try: poll_tunnel(t); n += 1
            except Exception: log.exception("ipsec poll %s", t.get("id"))
    return n


@router.post("/ipsec/{tid}/monitor")
def ipsec_monitor_toggle(tid: int, u=Depends(user), on: str = Form("")):
    staff(u)
    from . import ipsec
    t = ipsec._require_tun(u, tid, write=True)
    ex("UPDATE ipsec_tunnels SET monitor=? WHERE id=?", (1 if on == "1" else 0, tid))
    audit(u, f"ipsec tunnel #{tid} scheduled polling {'on' if on == '1' else 'off'}")
    return _go(f"/ipsec/{tid}", f"Scheduled tunnel-down alerting {'enabled' if on == '1' else 'disabled'}")


@router.post("/ipsec/monitor-settings")
def ipsec_monitor_settings(u=Depends(user), poll_all: str = Form(""), minutes: str = Form("5")):
    require(u, "Admin")
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    m = str(max(1, min(1440, int(minutes)))) if str(minutes).isdigit() else "5"
    _setset("ipsec_poll_all", "1" if poll_all == "1" else "0"); _setset("ipsec_poll_minutes", m)
    audit(u, f"ipsec scheduled polling: all={poll_all == '1'} every {m} min")
    return _go("/monitoring/thresholds", "IPsec polling settings saved")


# ---------- thresholds UI/API ----------
def _orgs_for(u):
    if u.get("is_platform_admin"): return raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"]); allowed = (sc or {}).get("allowed") or set() if isinstance(sc, dict) else set()
    return [o for o in raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]


def _num(v):
    v = (v or "").strip()
    if not v: return None
    try: return float(v)
    except ValueError: raise HTTPException(400, "Thresholds must be numbers")


def _scope_check(u, org_id, asset_id):
    """Global rows: global admin. Customer rows: write access on that org. Device rows: write access on the device's org."""
    if asset_id:
        a = q("SELECT id, org_id FROM assets WHERE id=?", (asset_id,), one=True)
        if not a: raise HTTPException(404, "Asset not found")
        ten.require_org_access(u, a["org_id"], write=True); return a["org_id"], asset_id
    if org_id:
        ten.require_org_access(u, org_id, write=True); return int(org_id), None
    if not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator can change global defaults")
    return None, None


@router.get("/monitoring/thresholds", response_class=HTMLResponse)
def thresholds_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = q("SELECT * FROM mon_thresholds ORDER BY metric, org_id, asset_id")
    if u.get("is_platform_admin"): rows = raw("SELECT * FROM mon_thresholds ORDER BY metric, org_id, asset_id")
    names = {a["id"]: a["name"] for a in q("SELECT id, name FROM assets")}
    orgs = {o["id"]: o["name"] for o in _orgs_for(u)}
    for r in rows:
        r["scope"] = f"Device: {names.get(r['asset_id'], r['asset_id'])}" if r["asset_id"] else f"Customer: {orgs.get(r['org_id'], r['org_id'])}" if r["org_id"] else "Global default"
        r["label"] = METRICS.get(r["metric"], r["metric"])
    rows.sort(key=lambda r: (r["label"].casefold(), r["scope"] != "Global default", r["scope"].casefold()))
    return render(request, "mon_thresholds.html", u, rows=rows, metrics=sorted(METRICS.items(), key=lambda x: x[1].casefold()), orgs=sorted(orgs.items(), key=lambda x: x[1].casefold()),
                  assets=sorted(names.items(), key=lambda x: (x[1] or "").casefold()), msg=msg, ip_all=_setting("ipsec_poll_all", "0"), ip_min=_setting("ipsec_poll_minutes", "5"),
                  can_act=bool(u.get("is_platform_admin") or set(STAFF) & set(u.get("group_list") or [])))


def save_rule(u, metric, warn, crit, consecutive, enabled, page, org_id, asset_id, rid=None):
    if metric not in METRICS: raise HTTPException(400, "Unknown metric")
    oid, aid = _scope_check(u, int(org_id) if str(org_id or "").isdigit() else None, int(asset_id) if str(asset_id or "").isdigit() else None)
    w, c = _num(warn), _num(crit)
    if w is not None and c is not None and c < w: raise HTTPException(400, "Critical must be at or above warning")
    n = max(1, min(20, int(consecutive))) if str(consecutive or "").isdigit() else 1
    vals = (metric, w, c, n, 1 if enabled else 0, 1 if page else 0, u["username"], now(), oid, aid)
    if rid:
        old = (raw("SELECT * FROM mon_thresholds WHERE id=?", (rid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM mon_thresholds WHERE id=?", (rid,), one=True)
        if not old: raise HTTPException(404, "Rule not found")
        _scope_check(u, old["org_id"], old["asset_id"])
        ex("UPDATE mon_thresholds SET metric=?, warn=?, crit=?, consecutive=?, enabled=?, page=?, who=?, ts=?, org_id=?, asset_id=? WHERE id=?", vals + (rid,))
    else:
        if aid is not None:
            # Device rules apply to the device regardless of the organization recorded on the rule.
            dup = _preferred(raw("SELECT * FROM mon_thresholds WHERE metric=? AND asset_id=?", (metric, aid)))
        elif oid is None:
            dup = _preferred(raw("SELECT * FROM mon_thresholds WHERE metric=? AND org_id IS NULL AND asset_id IS NULL", (metric,)))
        else:
            dup = _preferred(raw("SELECT * FROM mon_thresholds WHERE metric=? AND org_id=? AND asset_id IS NULL", (metric, oid)))
        if dup:
            rid = dup["id"]; ex("UPDATE mon_thresholds SET metric=?, warn=?, crit=?, consecutive=?, enabled=?, page=?, who=?, ts=?, org_id=?, asset_id=? WHERE id=?", vals + (rid,))
        else: rid = ex("INSERT INTO mon_thresholds(metric, warn, crit, consecutive, enabled, page, who, ts, org_id, asset_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vals)
    audit(u, f"threshold rule #{rid} {metric} warn={w} crit={c} consecutive={n} enabled={bool(enabled)} page={bool(page)} org={oid} asset={aid}")
    return rid


@router.post("/monitoring/thresholds/save")
def thresholds_save(u=Depends(user), metric: str = Form(...), warn: str = Form(""), crit: str = Form(""), consecutive: str = Form("1"), enabled: str = Form(""),
                    page: str = Form(""), org_id: str = Form(""), asset_id: str = Form(""), rid: str = Form("")):
    staff(u)
    save_rule(u, metric, warn, crit, consecutive, enabled == "1", page == "1", org_id, asset_id, int(rid) if rid.isdigit() else None)
    return _go("/monitoring/thresholds", f"{METRICS.get(metric, metric)} rule saved")


@router.post("/monitoring/thresholds/{rid}/delete")
def thresholds_delete(rid: int, u=Depends(user)):
    staff(u)
    r = (raw("SELECT * FROM mon_thresholds WHERE id=?", (rid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM mon_thresholds WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404, "Rule not found")
    _scope_check(u, r["org_id"], r["asset_id"])
    if r["org_id"] is None and r["asset_id"] is None: raise HTTPException(400, "Global defaults can be edited or disabled, not deleted")
    ex("DELETE FROM mon_thresholds WHERE id=?", (rid,)); audit(u, f"threshold rule #{rid} {r['metric']} deleted")
    return _go("/monitoring/thresholds", "Rule deleted")


@router.get("/api/monitoring/thresholds")
def api_thresholds(u=Depends(user)):
    require(u, *VIEW)
    rows = raw("SELECT * FROM mon_thresholds") if u.get("is_platform_admin") else q("SELECT * FROM mon_thresholds")
    return JSONResponse({"rules": rows, "metrics": METRICS})


@router.post("/api/monitoring/thresholds")
async def api_thresholds_save(request: Request, u=Depends(user)):
    staff(u)
    b = await request.json()
    rid = save_rule(u, b.get("metric"), str(b.get("warn") if b.get("warn") is not None else ""), str(b.get("crit") if b.get("crit") is not None else ""),
                    str(b.get("consecutive") or 1), bool(b.get("enabled", True)), bool(b.get("page")), str(b.get("org_id") or ""), str(b.get("asset_id") or ""))
    return JSONResponse({"id": rid})


# ---------- maintenance windows ----------
@router.get("/monitoring/maintenance", response_class=HTMLResponse)
def maint_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = raw("SELECT * FROM maint_windows ORDER BY start DESC") if u.get("is_platform_admin") else q("SELECT * FROM maint_windows ORDER BY start DESC")
    t = dt.datetime.now()
    for r in rows: r["active"] = bool(r["enabled"]) and _active(r, t)
    supp = raw("SELECT * FROM alert_suppressions ORDER BY id DESC LIMIT 100") if u.get("is_platform_admin") else q("SELECT * FROM alert_suppressions ORDER BY id DESC LIMIT 100")
    assets = q("SELECT id, name, parent_asset_id FROM assets ORDER BY lower(name)")
    return render(request, "mon_maintenance.html", u, rows=rows, supp=supp, assets=assets, orgs=_orgs_for(u), recur=RECUR, msg=msg,
                  can_act=bool(u.get("is_platform_admin") or set(STAFF) & set(u.get("group_list") or [])))


def save_window(u, name, scope, org_id, asset_ids, start, end, recur, reason, wid=None):
    name = (name or "").strip()[:120]
    if not name: raise HTTPException(400, "Name is required")
    if scope not in ("customer", "devices", "global"): raise HTTPException(400, "Scope must be global, customer or devices")
    if recur not in RECUR: raise HTTPException(400, "Recurrence must be none, daily or weekly")
    try:
        s, e = dt.datetime.fromisoformat(start.replace("T", " ")), dt.datetime.fromisoformat(end.replace("T", " "))
    except (AttributeError, ValueError): raise HTTPException(400, "Start and end must be date-times")
    if e <= s: raise HTTPException(400, "End must be after start")
    ids = sorted({int(x) for x in (asset_ids or []) if str(x).isdigit()})
    oid = None
    if scope == "global":
        if not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator can create a global window")
    elif scope == "customer":
        if not str(org_id or "").isdigit(): raise HTTPException(400, "Pick a customer")
        oid = ten.require_org_access(u, int(org_id), write=True)
    else:
        if not ids: raise HTTPException(400, "Pick at least one device")
        orgs = set()
        for i in ids:
            a = q("SELECT id, org_id FROM assets WHERE id=?", (i,), one=True)
            if not a: raise HTTPException(404, "Asset not found")
            ten.require_org_access(u, a["org_id"], write=True); orgs.add(a["org_id"])
        oid = orgs.pop() if len(orgs) == 1 else None
        if oid is None and not u.get("is_platform_admin"): raise HTTPException(400, "A device window must stay inside one customer")
    vals = (name, scope, ",".join(map(str, ids)), s.isoformat(sep=" "), e.isoformat(sep=" "), recur, (reason or "")[:500], u["username"], now(), oid)
    if wid:
        old = (raw("SELECT * FROM maint_windows WHERE id=?", (wid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM maint_windows WHERE id=?", (wid,), one=True)
        if not old: raise HTTPException(404, "Window not found")
        ten.require_org_access(u, old["org_id"], write=True)
        ex("UPDATE maint_windows SET name=?, scope=?, asset_ids=?, start=?, end=?, recur=?, reason=?, who=?, ts=?, org_id=? WHERE id=?", vals + (wid,))
    else:
        wid = ex("INSERT INTO maint_windows(name, scope, asset_ids, start, end, recur, reason, who, ts, org_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vals)
    audit(u, f"maintenance window #{wid} '{name}' {scope} {vals[3]} -> {vals[4]} recur={recur}")
    return wid


@router.post("/monitoring/maintenance/save")
async def maint_save(request: Request, u=Depends(user)):
    staff(u)
    f = await request.form()
    wid = f.get("wid", "")
    save_window(u, f.get("name", ""), f.get("scope", "devices"), f.get("org_id", ""), f.getlist("asset_ids"), f.get("start", ""), f.get("end", ""),
                f.get("recur", "none"), f.get("reason", ""), int(wid) if str(wid).isdigit() else None)
    return _go("/monitoring/maintenance", "Maintenance window saved")


@router.post("/monitoring/maintenance/{wid}/delete")
def maint_delete(wid: int, u=Depends(user)):
    staff(u)
    w = (raw("SELECT * FROM maint_windows WHERE id=?", (wid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM maint_windows WHERE id=?", (wid,), one=True)
    if not w: raise HTTPException(404, "Window not found")
    ten.require_org_access(u, w["org_id"], write=True)
    ex("DELETE FROM maint_windows WHERE id=?", (wid,)); audit(u, f"maintenance window #{wid} '{w['name']}' deleted")
    return _go("/monitoring/maintenance", "Maintenance window deleted")


@router.get("/api/monitoring/maintenance")
def api_maint(u=Depends(user)):
    require(u, *VIEW)
    rows = raw("SELECT * FROM maint_windows") if u.get("is_platform_admin") else q("SELECT * FROM maint_windows")
    t = dt.datetime.now()
    from .. import tzlocal as _tz
    return JSONResponse({"timezone": _tz.server_tz_name(), "windows": [dict(r, active=bool(r["enabled"]) and _active(r, t)) for r in rows]})


@router.post("/api/monitoring/maintenance")
async def api_maint_save(request: Request, u=Depends(user)):
    staff(u)
    b = await request.json()
    wid = save_window(u, b.get("name"), b.get("scope", "devices"), str(b.get("org_id") or ""), b.get("asset_ids") or [], b.get("start", ""), b.get("end", ""),
                      b.get("recur", "none"), b.get("reason", ""))
    return JSONResponse({"id": wid})


@router.post("/assets/{aid}/parent")
def asset_parent(aid: int, u=Depends(user), parent_id: str = Form("")):
    staff(u)
    a = q("SELECT id, org_id, name FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    ten.require_org_access(u, a["org_id"], write=True)
    pid = int(parent_id) if parent_id.isdigit() else None
    if pid:
        p = q("SELECT id, org_id FROM assets WHERE id=?", (pid,), one=True)
        if not p: raise HTTPException(404, "Parent not found")
        if pid == aid: raise HTTPException(400, "A device cannot be its own parent")
        cur, seen = pid, set()
        while cur and cur not in seen:       # no loops
            seen.add(cur)
            r = raw("SELECT parent_asset_id FROM assets WHERE id=?", (cur,)); cur = r[0]["parent_asset_id"] if r else None
            if cur == aid: raise HTTPException(400, "That would create a dependency loop")
    ex("UPDATE assets SET parent_asset_id=? WHERE id=?", (pid, aid)); audit(u, f"asset {aid} parent -> {pid}")
    return _go(f"/assets/{aid}", "Parent device saved" if pid else "Parent device cleared")


# ---------- saved views ----------
def _home_org(u):
    if u.get("is_platform_admin"): return None
    sc = ten.scope_for_user(u["username"])
    roles = (sc or {}).get("roles") or {} if isinstance(sc, dict) else {}
    return min(roles) if roles else None


def views_for(u, page):
    rows = raw("SELECT * FROM saved_views WHERE page=? ORDER BY lower(name)", (page,))
    if u.get("is_platform_admin"): allowed = None
    else:
        sc = ten.scope_for_user(u["username"]); allowed = (sc.get("allowed") or set()) if isinstance(sc, dict) else set()
    out = []
    for r in rows:
        if r["owner"] == u["username"]: out.append(r); continue
        if not r["shared"]: continue
        if r["org_id"] is None:
            if allowed is None: out.append(r)
        elif allowed is None or r["org_id"] in allowed: out.append(r)
    return out


def _clean_query(qs):
    from urllib.parse import parse_qsl, urlencode
    return urlencode([(k, v) for k, v in parse_qsl(qs or "", keep_blank_values=False) if k not in ("msg", "page", "csrf_token")])[:1000]


def _view_for_write(u, vid):
    r = (raw("SELECT * FROM saved_views WHERE id=?", (vid,)) or [None])[0]
    if not r or r not in views_for(u, r["page"]): raise HTTPException(404, "View not found")
    if r["owner"] != u["username"] and not u.get("is_platform_admin"):
        if not r["shared"] or r["org_id"] is None: raise HTTPException(403, "Only the owner can change this view")
        ten.require_org_access(u, r["org_id"], write=True)
    return r


@router.get("/api/views/list")
def api_views(page: str, u=Depends(user)):
    if page not in VIEW_PAGES: raise HTTPException(400, "Unknown page")
    return JSONResponse({"views": [dict(id=r["id"], name=r["name"], query=r["query"], shared=bool(r["shared"]), owner=r["owner"]) for r in views_for(u, page)]})


@router.post("/views/save")
def view_save(u=Depends(user), page: str = Form(...), name: str = Form(...), query: str = Form(""), shared: str = Form(""), vid: str = Form("")):
    if page not in VIEW_PAGES: raise HTTPException(400, "Unknown page")
    name = name.strip()[:80]
    if not name: raise HTTPException(400, "Name is required")
    qs = _clean_query(query); sh = 1 if shared == "1" else 0
    if vid.isdigit():
        r = _view_for_write(u, int(vid))
        ex("UPDATE saved_views SET name=?, query=?, shared=?, ts=? WHERE id=?", (name, qs, sh, now(), r["id"])); i = r["id"]
    else:
        i = ex("INSERT INTO saved_views(page, name, query, owner, shared, org_id, ts) VALUES(?,?,?,?,?,?,?)", (page, name, qs, u["username"], sh, _home_org(u), now()))
    audit(u, f"saved view #{i} '{name}' on {page} ({'shared' if sh else 'personal'})")
    return _go(page + ("?" + qs if qs else ""), f"View '{name}' saved")


@router.post("/views/{vid}/delete")
def view_delete(vid: int, u=Depends(user)):
    r = _view_for_write(u, vid)
    ex("DELETE FROM saved_views WHERE id=?", (vid,)); audit(u, f"saved view #{vid} '{r['name']}' deleted")
    return _go(r["page"], f"View '{r['name']}' deleted")


# ---------- notification routes ----------
@router.get("/alerts/routing", response_class=HTMLResponse)
def routing_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = raw("SELECT * FROM notify_routes ORDER BY lower(name)") if u.get("is_platform_admin") else q("SELECT * FROM notify_routes ORDER BY lower(name)")
    logs = raw("SELECT * FROM notify_route_log ORDER BY id DESC LIMIT 50") if u.get("is_platform_admin") else q("SELECT * FROM notify_route_log ORDER BY id DESC LIMIT 50")
    teams = sorted({(r["owner_group"] or "").strip() for r in q("SELECT owner_group FROM assets") if (r["owner_group"] or "").strip()}, key=str.casefold)
    kinds = sorted({r["kind"] for r in q("SELECT DISTINCT kind FROM alerts") if r["kind"]} | {"DEVICE_DOWN", "DEVICE_WARN", "IPSEC_TUNNEL_DOWN"}, key=str.casefold)
    return render(request, "alert_routing.html", u, rows=rows, logs=logs, teams=teams, kinds=kinds, sevs=SEVERITIES, types=TARGET_TYPES, orgs=_orgs_for(u), msg=msg,
                  can_act=bool(u.get("is_platform_admin") or set(STAFF) & set(u.get("group_list") or [])))


def save_route(u, name, org_id, team, kind, min_sev, ttype, target, rid=None):
    name = (name or "").strip()[:80]
    if not name: raise HTTPException(400, "Name is required")
    if ttype not in TARGET_TYPES: raise HTTPException(400, "Target must be email, oncall or webhook")
    if min_sev and min_sev not in SEV_RANK: raise HTTPException(400, "Bad severity")
    target = (target or "").strip()[:500]
    if ttype == "webhook" and not target.startswith(("https://", "http://")): raise HTTPException(400, "Webhook target must be an http(s) URL")
    if ttype == "email" and "@" not in target: raise HTTPException(400, "Email target needs an address")
    oid = None
    if str(org_id or "").isdigit(): oid = ten.require_org_access(u, int(org_id), write=True)
    elif not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator can create an all-customer route")
    vals = (name, oid, (team or "").strip()[:80], (kind or "").strip()[:60], min_sev or "", ttype, target, u["username"], now())
    if rid:
        old = (raw("SELECT * FROM notify_routes WHERE id=?", (rid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM notify_routes WHERE id=?", (rid,), one=True)
        if not old: raise HTTPException(404, "Route not found")
        ten.require_org_access(u, old["org_id"], write=True)
        ex("UPDATE notify_routes SET name=?, org_id=?, match_team=?, match_kind=?, min_severity=?, target_type=?, target=?, who=?, ts=? WHERE id=?", vals + (rid,))
    else:
        rid = ex("INSERT INTO notify_routes(name, org_id, match_team, match_kind, min_severity, target_type, target, who, ts) VALUES(?,?,?,?,?,?,?,?,?)", vals)
    audit(u, f"notification route #{rid} '{name}' -> {ttype}")
    return rid


@router.post("/alerts/routing/save")
def routing_save(u=Depends(user), name: str = Form(...), org_id: str = Form(""), match_team: str = Form(""), match_kind: str = Form(""), min_severity: str = Form(""),
                 target_type: str = Form(...), target: str = Form(""), rid: str = Form("")):
    staff(u)
    save_route(u, name, org_id, match_team, match_kind, min_severity, target_type, target, int(rid) if rid.isdigit() else None)
    return _go("/alerts/routing", "Route saved")


@router.post("/alerts/routing/{rid}/delete")
def routing_delete(rid: int, u=Depends(user)):
    staff(u)
    r = (raw("SELECT * FROM notify_routes WHERE id=?", (rid,)) or [None])[0] if u.get("is_platform_admin") else q("SELECT * FROM notify_routes WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404, "Route not found")
    ten.require_org_access(u, r["org_id"], write=True)
    ex("DELETE FROM notify_routes WHERE id=?", (rid,)); audit(u, f"notification route #{rid} '{r['name']}' deleted")
    return _go("/alerts/routing", "Route deleted")


@router.get("/api/alerts/routes")
def api_routes(u=Depends(user)):
    require(u, *VIEW)
    return JSONResponse({"routes": raw("SELECT * FROM notify_routes") if u.get("is_platform_admin") else q("SELECT * FROM notify_routes")})


# ---------- scheduler ----------
_last = {"t": 0.0}
def tick():
    ipsec_tick()
    if time.time() - _last["t"] < 3600: return
    _last["t"] = time.time()
    try:
        r = retention()
        if r["dropped"] or r["folded"]:
            ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"interface retention: {r['folded']} raw -> {r['hourly']} hourly, {r['dropped']} expired"))
    except Exception: log.exception("iface retention")


def _views_ctx(u, page):
    try: return views_for(u, page)
    except Exception: return []

def parent_choices(aid):
    a = q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)
    rows = q("SELECT id, name, org_id FROM assets WHERE id!=? AND COALESCE(demo,0)=0 ORDER BY lower(name)", (aid,))
    return [r for r in rows if not a or r["org_id"] == a["org_id"]]

JINJA = {"iface_table": iface_table, "saved_views_for": _views_ctx, "parent_choices": parent_choices}


# ── Pillar 100: Server Monitoring Thresholds, Maintenance & Suppression Hygiene

def audit_monitoring_suppression_hygiene(*, top_n: int = 25) -> dict:
    """Audit mon_thresholds, maint_windows, and alert_suppressions for disabled thresholds, unreasoned/long maintenance windows, and unlinked suppressions."""
    from datetime import datetime, timezone
    now_dt = datetime.now(timezone.utc)
    try:
        thresh = [dict(r) for r in q("SELECT id, metric, warn, crit, enabled FROM mon_thresholds ORDER BY id DESC LIMIT 500")]
    except Exception:
        thresh = []
    try:
        windows = [dict(r) for r in q("SELECT id, name, start, end, enabled, reason FROM maint_windows ORDER BY id DESC LIMIT 500")]
    except Exception:
        windows = []
    try:
        supps = [dict(r) for r in q("SELECT id, kind, severity, reason, window_id FROM alert_suppressions ORDER BY id DESC LIMIT 500")]
    except Exception:
        supps = []
    disabled_thresh = [t for t in thresh if int(t.get("enabled") or 0) == 0]
    invalid_thresh = [t for t in thresh if t.get("warn") is not None and t.get("crit") is not None and float(t["warn"]) >= float(t["crit"])]
    unreasoned_win = [w for w in windows if int(w.get("enabled") or 0) == 1 and not (w.get("reason") or "").strip()]
    unlinked_supps = [x for x in supps if x.get("window_id") is None and not (x.get("reason") or "").strip()]
    findings = []
    for t in invalid_thresh[:top_n]:
        findings.append({
            "severity": "high",
            "category": "inverted_monitoring_threshold",
            "threshold_id": t.get("id"),
            "detail": f"Monitoring threshold #{t.get('id')} ({t.get('metric')}) has warn ({t.get('warn')}) >= crit ({t.get('crit')}).",
        })
    for w in unreasoned_win[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unreasoned_maintenance_window",
            "window_id": w.get("id"),
            "detail": f"Enabled maintenance window #{w.get('id')} ('{w.get('name') or 'window'}') has no justification reason.",
        })
    for x in unlinked_supps[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unjustified_alert_suppression",
            "suppression_id": x.get("id"),
            "detail": f"Alert suppression #{x.get('id')} ({x.get('kind')}/{x.get('severity')}) has no linked maintenance window or reason.",
        })
    for t in disabled_thresh[:top_n]:
        findings.append({
            "severity": "low",
            "category": "disabled_monitoring_threshold",
            "threshold_id": t.get("id"),
            "detail": f"Monitoring threshold #{t.get('id')} ({t.get('metric')}) is disabled.",
        })
    score = 100
    score -= min(35, len(invalid_thresh) * 15)
    score -= min(25, len(unreasoned_win) * 10)
    score -= min(25, len(unlinked_supps) * 10)
    score -= min(15, len(disabled_thresh) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.monitoring_suppression_hygiene.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_thresholds": len(thresh),
            "disabled_thresholds": len(disabled_thresh),
            "invalid_thresholds": len(invalid_thresh),
            "unreasoned_maint_windows": len(unreasoned_win),
            "unjustified_suppressions": len(unlinked_supps),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/monitoring-suppression-hygiene-audit")
def api_monitoring_suppression_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_monitoring_suppression_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Server Monitoring Thresholds, Maintenance & Suppression Hygiene ({data['grade']} / {data['score']})",
            f"- Thresholds: {sm['total_thresholds']} (disabled {sm['disabled_thresholds']}, inverted {sm['invalid_thresholds']}) | Unreasoned Maint Windows: {sm['unreasoned_maint_windows']} | Unjustified Suppressions: {sm['unjustified_suppressions']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
