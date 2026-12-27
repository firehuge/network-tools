"""Admin Master CMDB Sync (0.32.0): one click (or an opt-in schedule, OFF by default) pulls fresh data from every source MMIT
already has and fills the CMDB.

Sources (alphabetical): agents (queue refresh_inventory over the agent's outbound 443 pull + reconcile the latest agent telemetry),
certificates (read-only TLS probe + device-API certificate inventory), device API (read-only identity calls through the saved read
connection, never api_write), SNMP (SNMPv3 GET of sysDescr / sysName / sysLocation / entity serial + model, interface counts), SSH
(read-only 'show version' style command through the saved SSH login, short timeouts), topology (links and neighbors).

Hand-typed CMDB values are kept: a field is overwritten only when it is empty, still holds the value automation last wrote
(cmdb_field_src) or the source's own earlier report, unless the admin ticks 'Refresh OS / model / serial even if manually edited'.
Runs execute in a background thread with bounded concurrency and a single-run lock. The schedule is OFF by default, never runs at
startup (a window must open after the process started), is a no-op when disabled and skips missed windows instead of firing late."""
import csv, io, json, time, threading, datetime as dt
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, Response, JSONResponse, RedirectResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cmdb_sync_runs(id INTEGER PRIMARY KEY, started TEXT, finished TEXT, status TEXT DEFAULT 'running', trigger TEXT, who TEXT,
  sources TEXT, scope TEXT, overwrite INTEGER DEFAULT 0, assets INTEGER DEFAULT 0, updated INTEGER DEFAULT 0, queued INTEGER DEFAULT 0,
  unchanged INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, summary TEXT);
CREATE TABLE IF NOT EXISTS cmdb_sync_results(id INTEGER PRIMARY KEY, run_id INTEGER, asset_id INTEGER, asset_name TEXT, source TEXT, status TEXT,
  fields_changed TEXT, duration_ms INTEGER, message TEXT, job_id INTEGER, ts TEXT);
CREATE INDEX IF NOT EXISTS idx_cmdb_sync_results_run ON cmdb_sync_results(run_id);
CREATE TABLE IF NOT EXISTS cmdb_field_src(asset_id INTEGER, field TEXT, value TEXT, source TEXT, ts TEXT, PRIMARY KEY(asset_id, field));
CREATE TABLE IF NOT EXISTS cmdb_facts(asset_id INTEGER, source TEXT, k TEXT, v TEXT, ts TEXT, PRIMARY KEY(asset_id, source, k));
"""
SOURCES = {"agents": "Agents (queue immediate inventory refresh)", "certs": "Certificates (TLS & Device API)",
           "api": "Device API (firewalls & appliances)", "snmp": "SNMP (sysDescr / OS / serial / interfaces)",
           "ssh": "SSH (read-only facts)", "topology": "Topology (links & neighbors)"}          # labels alphabetical
STATUSES = ("updated", "queued", "unchanged", "skipped", "error")
FIELDS = ("ip", "model", "os_version", "serial")
JUNK = {"unknown", "n/a", "na", "none", "null", "-", "0", "not available", "not specified"}   # placeholder values a device may report
INTERVALS = (4, 6, 12, 24)
DAYS = ("Daily", "Friday", "Monday", "Saturday", "Sunday", "Thursday", "Tuesday", "Wednesday")   # Daily first, then alphabetical
WEEKDAY = {"Monday": 0, "Tuesday": 1, "Wednesday": 2, "Thursday": 3, "Friday": 4, "Saturday": 5, "Sunday": 6}
AGENT_JOBS_MIN = {"windows": (2, 3, 0), "linux": (2, 2, 0)}
WORKERS, TIMEOUT_S = 6, 25
PROCESS_START = dt.datetime.now()
_LOCK = threading.Lock()


def migrate(): pass


# ---------------------------------------------------------------- field provenance (manual values are kept)
def _rec(aid, field):
    r = q("SELECT value FROM cmdb_field_src WHERE asset_id=? AND field=?", (aid, field), one=True)
    return r["value"] if r else None


def record_auto(aid, field, value, source):
    ex("INSERT INTO cmdb_field_src(asset_id,field,value,source,ts) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,field) DO UPDATE SET value=excluded.value, "
       "source=excluded.source, ts=excluded.ts", (aid, field, value, source, now()))


def is_auto(aid, field, cur, also=()):
    """True when the current value may be replaced: empty, last automation-written value, or one of the source's own earlier values."""
    cur = (cur or "").strip()
    if not cur: return True
    rec = _rec(aid, field)
    if rec is not None and rec.strip() == cur: return True
    return any(a and (cur == a.strip() or cur.startswith(a.strip().split(" · ")[0] + " · ")) for a in also)


def set_field(aid, field, new, source, overwrite=False, also=()):
    """-> ('changed', old) | ('same', old) | ('kept', old) (manual value preserved)."""
    if field not in FIELDS: raise ValueError(field)
    new = (str(new) if new is not None else "").strip()[:80]
    if not new or new.lower() in JUNK: return "same", None
    _sel_map = {
        "ip": "SELECT ip FROM assets WHERE id=?",
        "model": "SELECT model FROM assets WHERE id=?",
        "os_version": "SELECT os_version FROM assets WHERE id=?",
        "serial": "SELECT serial FROM assets WHERE id=?",
    }
    _upd_map = {
        "ip": "UPDATE assets SET ip=? WHERE id=?",
        "model": "UPDATE assets SET model=? WHERE id=?",
        "os_version": "UPDATE assets SET os_version=? WHERE id=?",
        "serial": "UPDATE assets SET serial=? WHERE id=?",
    }
    a = q(_sel_map[field], (aid,), one=True)
    if not a: return "same", None
    cur = (a.get(field) or "").strip()
    if cur == new: record_auto(aid, field, new, source); return "same", cur
    if not overwrite and not is_auto(aid, field, cur, also): return "kept", cur
    ex(_upd_map[field], (new, aid)); record_auto(aid, field, new, source)
    return "changed", cur


def set_fact(aid, source, k, v):
    v = "" if v is None else str(v)[:200]
    old = q("SELECT v FROM cmdb_facts WHERE asset_id=? AND source=? AND k=?", (aid, source, k), one=True)
    ex("INSERT INTO cmdb_facts(asset_id,source,k,v,ts) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,source,k) DO UPDATE SET v=excluded.v, ts=excluded.ts", (aid, source, k, v, now()))
    return (old or {}).get("v") != v and (old is not None or v != "")


def facts(aid):
    return q("SELECT source, k, v, ts FROM cmdb_facts WHERE asset_id=? ORDER BY source, k", (aid,))


class Acc:
    def __init__(s, aid, source, overwrite): s.aid, s.src, s.ow, s.changed, s.kept = aid, source, overwrite, [], []
    def field(s, f, v, also=()):
        st, old = set_field(s.aid, f, v, s.src, s.ow, also)
        if st == "changed": s.changed.append(f"{f}: {old or '(empty)'} -> {str(v).strip()[:80]}")
        elif st == "kept": s.kept.append(f)
    def fact(s, k, v):
        if v in (None, ""): return
        if set_fact(s.aid, s.src, k, v): s.changed.append(f"{k}: {v}")
    def note(s): return ("kept manual " + ", ".join(sorted(s.kept))) if s.kept else ""


# ---------------------------------------------------------------- sources (all read-only toward devices)
def _ver(v):
    try: return tuple(int(x) for x in (v or "0").split(".")[:3])
    except ValueError: return (0, 0, 0)


def src_agents(a, ow, who):
    from . import patching
    g = q("SELECT * FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (a["id"],), one=True)
    if not g: return None
    acc = Acc(a["id"], "agent", ow)
    s = q("SELECT * FROM asset_patch_status WHERE asset_id=?", (a["id"],), one=True) or {}
    full = ""
    if s.get("os_name"):
        full = s["os_name"] + (f" (build {s['os_build']})" if s.get("os_build") else (f" · kernel {s['kernel']}" if s.get("kernel") and s.get("os_family") == "linux" else ""))
    acc.field("os_version", full or g.get("os"), also=(g.get("os") or "", s.get("os_name") or ""))
    if not (a.get("ip") or "").strip() and g.get("last_ip"): acc.field("ip", g["last_ip"])
    for k, v in (("hostname", g.get("hostname")), ("kernel", s.get("kernel")), ("arch", s.get("arch")), ("agent_version", g.get("version")),
                 ("software_count", s.get("sw_count")), ("pending_updates", s.get("pending_total"))):
        acc.fact(k, v)
    for k in ("cpu", "mem", "disk"):
        if a.get(k) is not None: set_fact(a["id"], "agent", k + "_pct", round(float(a[k]), 1))
    plat = "windows" if (g.get("platform") == "windows" or "windows" in (g.get("os") or "").lower()) else "linux"
    fresh = (g.get("last_seen") or "") >= (dt.datetime.now() - dt.timedelta(days=7)).isoformat(sep=" ")[:19]
    jid, msg = None, ""
    if _ver(g.get("version")) < AGENT_JOBS_MIN[plat]:
        msg = f"agent {g.get('version')} cannot run refresh jobs (needs {'Windows 2.3.0' if plat == 'windows' else 'Linux 2.2.0'}+); telemetry reconciled"
    elif not fresh: msg = f"agent offline since {g.get('last_seen') or 'never'}; no job queued"
    else:
        jid = patching.queue(a["id"], "refresh_inventory", who or "cmdb-sync"); msg = f"refresh_inventory job #{jid} queued (picked up on next check-in)"
    st = "updated" if acc.changed else ("queued" if jid else ("skipped" if not fresh else "unchanged"))
    return st, acc.changed, "; ".join(x for x in (msg, acc.note()) if x), jid


def _conn(a, method):
    from . import fwretrieve, netcfg
    ip = (a.get("ip") or "").partition(":")[0].strip()
    if not ip: return None, "no management IP"
    for c in fwretrieve.candidates(a):
        if c.get("method") != method: continue
        if (c.get("host") or "").strip() and c["host"].strip() != ip: continue   # never talk to a host other than the CMDB IP
        if c.get("dc_id") is None and not c.get("cred_id"): continue
        cr = netcfg._creds({**c, "asset_id": a["id"]}) or {}
        if not (cr.get("api_key") or (cr.get("username") and cr.get("password"))): continue
        return {"vendor": c["vendor"], "host": ip, "port": c.get("port") or cr.get("port"), "verify": bool(c.get("verify_tls")), "cr": cr}, None
    return None, f"no saved read-only {method.upper()} connection"


def _apply_identity(acc, r, prev=""):
    acc.field("os_version", r.get("version"), also=(prev,))
    acc.field("model", r.get("model")); acc.field("serial", r.get("serial"))
    acc.fact("hostname", r.get("hostname")); acc.fact("uptime", r.get("uptime"))


def _prev_version(a, method):
    r = q("SELECT last_result FROM device_creds WHERE asset_id=? AND method=?", (a["id"], method), one=True)
    try: return (json.loads((r or {}).get("last_result") or "{}") or {}).get("version") or ""
    except Exception: return ""


def src_api(a, ow, who):
    from .. import agentless
    cn, why = _conn(a, "api")
    if not cn: return None if why.startswith("no saved") else ("skipped", [], why, None)
    acc = Acc(a["id"], "device-api", ow)
    r = agentless.poll_api(cn["vendor"], cn["host"], cn["port"], cn["cr"], cn["verify"])   # GET / op 'show system info' only
    _apply_identity(acc, r, _prev_version(a, "api"))
    try:
        from . import topo
        if cn["vendor"] in topo.API_COLLECTORS and not (cn["vendor"] == "paloalto" and topo.P.is_panorama(a)):
            d, _n = topo.API_COLLECTORS[cn["vendor"]](cn)
            ifs = d.get("ifaces") or []
            if ifs: acc.fact("interfaces", len(ifs))
    except Exception: pass
    return ("updated" if acc.changed else "unchanged"), acc.changed, acc.note() or f"{cn['vendor']} read-only API", None


def src_ssh(a, ow, who):
    from .. import agentless
    cn, why = _conn(a, "ssh")
    if not cn: return None
    acc = Acc(a["id"], "ssh", ow)
    r = agentless.poll_ssh(cn["vendor"], cn["host"], cn["port"], cn["cr"])   # one allow-listed read-only show command
    if r.get("note") and not r.get("version"): return "skipped", [], r["note"][:200], None
    _apply_identity(acc, r, _prev_version(a, "ssh"))
    return ("updated" if acc.changed else "unchanged"), acc.changed, acc.note() or f"{cn['vendor']} read-only SSH", None


def src_snmp(a, ow, who):
    import asyncio
    from .. import snmpv3, agents, monitor
    cfg = snmpv3.asset_cfg(a)
    if not cfg or not (a.get("ip") or "").strip(): return None
    ip = a["ip"].partition(":")[0]
    acc = Acc(a["id"], "snmp", ow)
    d = asyncio.run(agents.snmp_identify(ip, cfg))
    descr = (d.get("sysDescr") or "").strip()
    acc.field("os_version", descr.splitlines()[0][:80] if descr else None)
    acc.field("model", d.get("model")); acc.field("serial", d.get("serial"))
    acc.fact("sysName", d.get("sysName")); acc.fact("sysLocation", d.get("sysLocation"))
    try:
        vals = asyncio.run(monitor.snmp_poll(ip, agents.snmp_auth_obj(cfg)))
        monitor.record(a["id"], "snmp", vals)
        acc.fact("interfaces_up", vals.get("iface_up")); acc.fact("interfaces_down", vals.get("iface_down"))
    except Exception: pass
    return ("updated" if acc.changed else "unchanged"), acc.changed, acc.note() or "SNMPv3 read-only GET", None


def _cert_snap(aid):
    r = q("SELECT COUNT(*) n, MIN(not_after) soon FROM certs WHERE asset_id=?", (aid,), one=True) or {}
    return (r.get("n") or 0, r.get("soon") or "")


def src_certs(a, ow, who):
    from . import certmon
    tls = bool(a.get("ip")) and bool(certmon.asset_targets(a, explicit=False))
    dev = any(x["id"] == a["id"] for x in _CERT_DEVICES.get("rows", []))
    if not tls and not dev: return None
    before = _cert_snap(a["id"]); errs = []
    if tls: errs += certmon.probe_asset(a, explicit=False)[1]
    if dev:
        _n, e = certmon.device_api(a)
        if e: errs.append(e)
    after = _cert_snap(a["id"])
    ch = [f"certificates: {before[0]} -> {after[0]}"] if before[0] != after[0] else []
    if before[1] != after[1] and after[1]: ch.append(f"soonest expiry: {after[1][:10]}")
    st = "error" if errs and after[0] == 0 else ("updated" if ch else "unchanged")
    return st, ch, ("; ".join(errs)[:300] if errs else f"{after[0]} certificate(s) linked"), None


_CERT_DEVICES = {}
RUNNERS = {"agents": src_agents, "api": src_api, "certs": src_certs, "snmp": src_snmp, "ssh": src_ssh}


# ---------------------------------------------------------------- scope + run
def scope_assets(scope):
    sql, args = "SELECT * FROM assets WHERE COALESCE(demo,0)=0", []
    sc = scope or {}
    if sc.get("asset_id"): sql += " AND id=?"; args.append(int(sc["asset_id"]))
    if sc.get("site"): sql += " AND COALESCE(site,'')=?"; args.append(sc["site"])
    if sc.get("type"): sql += " AND COALESCE(type,'')=?"; args.append(sc["type"])
    if sc.get("org_id"): sql += " AND org_id=?"; args.append(int(sc["org_id"]))
    return q(sql + " ORDER BY lower(name)", tuple(args))


def _add(run_id, a, source, st, ch, msg, ms, jid=None):
    ex("INSERT INTO cmdb_sync_results(run_id,asset_id,asset_name,source,status,fields_changed,duration_ms,message,job_id,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (run_id, a.get("id") if a else None, (a or {}).get("name") or "(all assets)", source, st, "; ".join(ch or [])[:2000], ms, (msg or "")[:500], jid, now()))
    _run_inc = {
        "updated": "UPDATE cmdb_sync_runs SET updated=updated+1 WHERE id=?",
        "queued": "UPDATE cmdb_sync_runs SET queued=queued+1 WHERE id=?",
        "unchanged": "UPDATE cmdb_sync_runs SET unchanged=unchanged+1 WHERE id=?",
        "skipped": "UPDATE cmdb_sync_runs SET skipped=skipped+1 WHERE id=?",
        "error": "UPDATE cmdb_sync_runs SET errors=errors+1 WHERE id=?",
    }
    if st in _run_inc: ex(_run_inc[st], (run_id,))


def _one(run_id, a, source, ow, who):
    t0 = time.monotonic()
    try:
        r = RUNNERS[source](a, ow, who)
        if r is None: return
        st, ch, msg, jid = r
    except Exception as e:
        st, ch, msg, jid = "error", [], f"{type(e).__name__}: {str(e)[:200]}", None
    _add(run_id, a, source, st, ch, msg, int((time.monotonic() - t0) * 1000), jid)


def start_run(sources, scope=None, overwrite=False, trigger="manual", who="system", wait=False):
    """-> run id, or None when another master sync is running (single-run lock)."""
    srcs = [s for s in sorted(SOURCES) if s in set(sources or [])]
    if not srcs: raise ValueError("pick at least one source")
    if not _LOCK.acquire(False): return None
    try:
        rid = ex("INSERT INTO cmdb_sync_runs(started,status,trigger,who,sources,scope,overwrite) VALUES(?,?,?,?,?,?,?)",
                 (now(), "running", trigger, who, ",".join(srcs), json.dumps(scope or {}), 1 if overwrite else 0))
    except Exception:
        _LOCK.release(); raise
    th = threading.Thread(target=_worker, args=(rid, srcs, scope or {}, overwrite, who), daemon=True, name=f"cmdb-sync-{rid}")
    th.start()
    if wait: th.join()
    return rid


def _worker(rid, srcs, scope, ow, who):
    try:
        assets = scope_assets(scope)
        ex("UPDATE cmdb_sync_runs SET assets=? WHERE id=?", (len(assets), rid))
        if "certs" in srcs:
            from . import certmon
            try: _CERT_DEVICES["rows"] = certmon.device_assets()
            except Exception: _CERT_DEVICES["rows"] = []
        with ThreadPoolExecutor(WORKERS) as pool:
            futs = [pool.submit(_one, rid, a, s, ow, who) for a in assets for s in srcs if s in RUNNERS]
            for f in futs:
                try: f.result(timeout=TIMEOUT_S * 4)
                except Exception: pass
        if "topology" in srcs: _topology(rid, assets, scope)
        r = q("SELECT * FROM cmdb_sync_runs WHERE id=?", (rid,), one=True)
        summ = f"{r['assets']} assets · {r['updated']} updated · {r['queued']} queued · {r['unchanged']} unchanged · {r['skipped']} skipped · {r['errors']} errors"
        ex("UPDATE cmdb_sync_runs SET status='done', finished=?, summary=? WHERE id=?", (now(), summ, rid))
    except Exception as e:
        ex("UPDATE cmdb_sync_runs SET status='failed', finished=?, summary=? WHERE id=?", (now(), f"{type(e).__name__}: {str(e)[:200]}", rid))
    finally:
        _LOCK.release()


def _topology(rid, assets, scope):
    from . import topo
    t0 = time.monotonic(); start = now()
    try:
        if scope.get("asset_id") or scope.get("site") or scope.get("type") or scope.get("org_id"):
            links = 0
            for a in assets[:50]: links = topo.collect_all(only=a["id"]).get("links")
        else: links = topo.collect_all().get("links")
        for r in q("SELECT t.asset_id, t.source, t.error, a.name FROM topo_src t JOIN assets a ON a.id=t.asset_id WHERE t.ts>=? ORDER BY lower(a.name)", (start,)):
            if assets and r["asset_id"] not in {x["id"] for x in assets}: continue
            _add(rid, {"id": r["asset_id"], "name": r["name"]}, "topology", "error" if r["error"] else "updated",
                 [] if r["error"] else [f"neighbors refreshed ({r['source']})"], r["error"] or "", 0)
        n = len(links) if isinstance(links, (list, tuple)) else links
        _add(rid, None, "topology", "updated", [f"links rebuilt: {n}"], "map refreshed", int((time.monotonic() - t0) * 1000))
    except Exception as e:
        _add(rid, None, "topology", "error", [], f"{type(e).__name__}: {str(e)[:200]}", int((time.monotonic() - t0) * 1000))


def on_agent_refresh(aid, jid):
    """A refresh_inventory job a sync queued came back Done: reconcile again and update that result row."""
    r = q("SELECT * FROM cmdb_sync_results WHERE job_id=? AND asset_id=? ORDER BY id DESC LIMIT 1", (jid, aid), one=True)
    if not r: return
    run = q("SELECT overwrite FROM cmdb_sync_runs WHERE id=?", (r["run_id"],), one=True) or {}
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: return
    acc = Acc(aid, "agent", bool(run.get("overwrite")))
    s = q("SELECT * FROM asset_patch_status WHERE asset_id=?", (aid,), one=True) or {}
    for k in ("kernel", "arch", "sw_count", "pending_total"): acc.fact({"sw_count": "software_count", "pending_total": "pending_updates"}.get(k, k), s.get(k))
    cur = (a.get("os_version") or "")
    ch = [x for x in (r["fields_changed"] or "").split("; ") if x] + acc.changed
    ex("UPDATE cmdb_sync_results SET status=?, fields_changed=?, message=? WHERE id=?",
       ("updated" if ch else "unchanged", "; ".join(ch)[:2000], f"agent job #{jid} done at {now()}; CMDB OS now: {cur[:80]}", r["id"]))


# ---------------------------------------------------------------- opt-in schedule (OFF by default)
def sched():
    def g(k, d=""): return setting(k) or d
    return {"enabled": g("cmdbsync_sched_enabled", "0") == "1", "mode": g("cmdbsync_sched_mode", "interval"), "hours": int(g("cmdbsync_sched_hours", "24") or 24),
            "time": g("cmdbsync_sched_time", "02:00"), "day": g("cmdbsync_sched_day", "Daily"),
            "sources": [s for s in g("cmdbsync_sched_sources", "agents").split(",") if s in SOURCES], "last": g("cmdbsync_sched_last", ""),
            "enabled_at": g("cmdbsync_sched_enabled_at", "")}


def _hm(s):
    try: hh, mm = [int(x) for x in (s or "02:00").split(":")[:2]]; return max(0, min(23, hh)), max(0, min(59, mm))
    except ValueError: return 2, 0


def _p(s):
    try: return dt.datetime.fromisoformat((s or "")[:19])
    except ValueError: return None


def next_run(sc, t=None):
    """Next slot strictly after t (None = disabled)."""
    if not sc["enabled"]: return None
    t = (t or dt.datetime.now()).replace(microsecond=0)
    if sc["mode"] == "interval":
        base = _p(sc["last"]) or _p(sc["enabled_at"]) or t
        nxt = base + dt.timedelta(hours=sc["hours"] if sc["hours"] in INTERVALS else 24)
        while nxt <= t: nxt += dt.timedelta(hours=sc["hours"] if sc["hours"] in INTERVALS else 24)   # missed slots are skipped
        return nxt
    hh, mm = _hm(sc["time"])
    for i in range(0, 8):
        d = (t + dt.timedelta(days=i)).replace(hour=hh, minute=mm, second=0)
        if d <= t: continue
        if sc["day"] == "Daily" or WEEKDAY.get(sc["day"]) == d.weekday(): return d
    return None


GRACE = dt.timedelta(minutes=5)


def due(sc, t=None, started=None):
    """True only inside a window that opened after this process started (never at startup) and within GRACE (missed windows skipped)."""
    if not sc["enabled"] or not sc["sources"]: return False
    t = t or dt.datetime.now(); started = started or PROCESS_START
    slot = next_run(sc, t - GRACE)
    if not slot or slot > t or slot < started: return False
    last = _p(sc["last"])
    return not (last and last >= slot)


def tick():
    sc = sched()
    if not sc["enabled"]: return       # strictly a no-op when disabled
    t = dt.datetime.now()
    if due(sc, t):
        setset("cmdbsync_sched_last", t.replace(microsecond=0).isoformat(sep=" "))
        rid = start_run(sc["sources"], {}, False, "schedule", "schedule")
        audit(None, f"cmdb sync: scheduled run #{rid}" if rid else "cmdb sync: scheduled run skipped (another run in progress)")


# ---------------------------------------------------------------- pages
def _admin(u): require(u, "Admin")


def run_status(rid):
    r = q("SELECT * FROM cmdb_sync_runs WHERE id=?", (rid,), one=True)
    if not r: return None
    res = q("SELECT r.*, j.status job_status FROM cmdb_sync_results r LEFT JOIN patch_jobs j ON j.id=r.job_id WHERE r.run_id=? ORDER BY lower(r.asset_name), r.source", (rid,))
    jobs = [x for x in res if x["job_id"]]
    return {"run": r, "results": res, "counts": {k: r[k if k != "error" else "errors"] for k in STATUSES},
            "jobs": {"queued": len(jobs), "picked_up": sum(1 for x in jobs if x["job_status"] in ("Sent", "Running", "Done", "Failed")),
                     "done": sum(1 for x in jobs if x["job_status"] == "Done")}}


def _form_sources(f, key="src"): return [s for s in f.getlist(key) if s in SOURCES]


@router.get("/cmdb")
def cmdb_alias(u=Depends(user)): return RedirectResponse("/assets", 303)


@router.get("/cmdb/sync", response_class=HTMLResponse)
def page(request: Request, msg: str = "", run: int = 0, u=Depends(user)):
    _admin(u)
    runs = q("SELECT * FROM cmdb_sync_runs ORDER BY id DESC LIMIT 25")
    rid = run or (runs[0]["id"] if runs else 0)
    sc = sched(); nr = next_run(sc)
    return render(request, "cmdb_sync.html", u, msg=msg, runs=runs, cur=run_status(rid) if rid else None, sources=SOURCES, sc=sc,
                  next_run=nr.isoformat(sep=" ") if nr else "Disabled", intervals=INTERVALS, days=DAYS, busy=_LOCK.locked(),
                  sites=[r["site"] for r in q("SELECT DISTINCT site FROM assets WHERE COALESCE(site,'')!='' ORDER BY lower(site)")],
                  types=[r["type"] for r in q("SELECT DISTINCT type FROM assets WHERE COALESCE(type,'')!='' ORDER BY lower(type)")],
                  orgs=q("SELECT id, name FROM orgs ORDER BY lower(name)"))


@router.post("/cmdb/sync/run")
async def run_now(request: Request, u=Depends(user)):
    _admin(u)
    f = await request.form(); srcs = _form_sources(f)
    if not srcs: return go("/cmdb/sync", "Pick at least one source")
    scope = {}
    if (f.get("scope") or "all") != "all":
        for k in ("site", "type"):
            if (f.get(k) or "").strip(): scope[k] = f.get(k).strip()[:120]
        if str(f.get("org_id") or "").isdigit(): scope["org_id"] = int(f.get("org_id"))
    ow = f.get("overwrite") == "1"
    rid = start_run(srcs, scope, ow, "manual", u["username"])
    if not rid: return go("/cmdb/sync", "A master CMDB sync is already running; wait for it to finish")
    audit(u, f"cmdb sync: manual run #{rid} sources={','.join(srcs)} scope={json.dumps(scope)} overwrite={'on' if ow else 'off'}")
    return RedirectResponse(f"/cmdb/sync?run={rid}", 303)


@router.post("/cmdb/{aid}/sync")
def sync_one(aid: int, u=Depends(user)):
    _admin(u)
    a = q("SELECT id, name FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    rid = start_run(list(SOURCES), {"asset_id": aid}, False, "asset", u["username"])
    if not rid: return go(f"/assets/{aid}", "A master CMDB sync is already running; try again in a minute")
    audit(u, f"cmdb sync: Sync now for asset #{aid} '{a['name']}' (run #{rid})")
    return RedirectResponse(f"/cmdb/sync?run={rid}", 303)


@router.get("/cmdb/{aid}")
def cmdb_asset_alias(aid: int, u=Depends(user)): return RedirectResponse(f"/assets/{aid}", 303)


@router.get("/cmdb/sync/runs/{rid}/status")
def status_json(rid: int, u=Depends(user)):
    _admin(u)
    s = run_status(rid)
    if not s: raise HTTPException(404, "no such run")
    return JSONResponse(s)


@router.get("/cmdb/sync/runs/{rid}.csv")
def run_csv(rid: int, u=Depends(user)):
    _admin(u)
    s = run_status(rid)
    if not s: raise HTTPException(404, "no such run")
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["Asset", "Source", "Status", "Fields changed", "Duration ms", "Message", "Agent job", "Job status", "Time"])
    for r in s["results"]:
        w.writerow([r["asset_name"], SOURCES.get(r["source"], r["source"]), r["status"], r["fields_changed"] or "", r["duration_ms"], r["message"] or "",
                    r["job_id"] or "", r["job_status"] or "", r["ts"]])
    audit(u, f"cmdb sync: run #{rid} CSV export ({len(s['results'])} rows)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=cmdb-sync-run-{rid}.csv", "Cache-Control": "no-store"})


@router.post("/cmdb/sync/schedule")
async def save_schedule(request: Request, u=Depends(user)):
    _admin(u)
    f = await request.form(); old = sched()
    en = f.get("enabled") == "1"; mode = f.get("mode") if f.get("mode") in ("interval", "time") else "interval"
    hours = int(f.get("hours")) if str(f.get("hours") or "").isdigit() and int(f.get("hours")) in INTERVALS else 24
    hh, mm = _hm(f.get("time") or "02:00"); day = f.get("day") if f.get("day") in DAYS else "Daily"
    srcs = _form_sources(f, "ssrc")
    if en and not srcs: return go("/cmdb/sync", "Pick at least one source for the schedule")
    setset("cmdbsync_sched_mode", mode); setset("cmdbsync_sched_hours", str(hours)); setset("cmdbsync_sched_time", f"{hh:02d}:{mm:02d}")
    setset("cmdbsync_sched_day", day); setset("cmdbsync_sched_sources", ",".join(srcs))
    if en and not old["enabled"]: setset("cmdbsync_sched_enabled_at", now())
    setset("cmdbsync_sched_enabled", "1" if en else "0")
    nr = next_run(sched())
    audit(u, f"cmdb sync: schedule {'ON' if en else 'OFF'} mode={mode} every={hours}h at={hh:02d}:{mm:02d} day={day} sources={','.join(srcs)}")
    return go("/cmdb/sync", f"Schedule saved: {'ON, next run ' + nr.isoformat(sep=' ') if en and nr else 'OFF'}")


JINJA = {"cmdb_facts": facts}


# ── Enterprise CMDB Reconciliation & Sync Integrity Auditor (v7.0.0) ──

def audit_cmdb_sync_integrity() -> dict:
    """Audit CIS Control 1 / ITIL CMDB sync run reliability, freshness, and asset reconciliation errors."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        runs = [dict(r) for r in _db.q(
            "SELECT id, started, finished, status, sources, assets, errors FROM cmdb_sync_runs ORDER BY id DESC"
        )]
    except Exception:
        runs = []
    try:
        res_err = [dict(r) for r in _db.q(
            "SELECT id, run_id, asset_id, asset_name, source, status, message FROM cmdb_sync_results "
            "WHERE LOWER(COALESCE(status, '')) IN ('error', 'failed') ORDER BY id DESC LIMIT 50"
        )]
    except Exception:
        res_err = []

    findings = []
    latest_dt = None
    for r in runs:
        rid = r.get("id")
        st = (r.get("status") or "").strip().lower()
        errs = int(r.get("errors") or 0)
        fin = (r.get("finished") or r.get("started") or "").strip()
        if fin:
            try:
                dt = datetime.fromisoformat(fin.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if latest_dt is None or dt > latest_dt:
                    latest_dt = dt
            except Exception:
                pass
        if st in ("failed", "error") or errs > 0:
            findings.append({
                "check_id": "CMDB-SYNC-FAILED-RUN",
                "severity": "high",
                "control": "CIS Control 1.1 / NIST CM-8 / ITIL SACM",
                "target": f"cmdb_run:{rid}",
                "detail": f"CMDB sync run #{rid} (sources={r.get('sources') or 'default'}) ended with status='{st}' and {errs} error(s).",
                "remediation": "Inspect failed connector credentials and asset mapping errors, then re-run CMDB reconciliation.",
            })

    if latest_dt is not None and (now - latest_dt).days > 7:
        findings.append({
            "check_id": "CMDB-SYNC-STALE",
            "severity": "medium",
            "control": "CIS Control 1.1 / NIST CM-8",
            "target": "cmdb_sync_runs",
            "detail": f"Most recent CMDB reconciliation run is {(now - latest_dt).days} days old (> 7-day freshness SLA).",
            "remediation": "Schedule automated daily or weekly CMDB discovery syncs.",
        })

    if res_err:
        findings.append({
            "check_id": "CMDB-SYNC-ASSET-ERRORS",
            "severity": "medium",
            "control": "NIST CM-8 / ISO 27001 A.5.9",
            "target": "cmdb_sync_results",
            "detail": f"{len(res_err)} asset-level CMDB sync result(s) recorded error/failed status.",
            "remediation": "Resolve per-asset reconciliation failures so inventory attributes stay authoritative.",
        })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["CIS Controls v8.1 1.1", "NIST SP 800-53 CM-8", "ITIL 4 SACM", "ISO 27001 A.5.9"],
        "summary": {
            "sync_runs": len(runs),
            "asset_sync_errors": len(res_err),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/cmdb-sync-integrity-audit")
def api_v1_cmdb_sync_integrity_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_cmdb_sync_integrity()
    _apiq.log_read(tok, "cmdb-sync-integrity-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# CMDB Reconciliation & Sync Integrity Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Sync runs: {res['summary']['sync_runs']} | Asset errors: {res['summary']['asset_sync_errors']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
