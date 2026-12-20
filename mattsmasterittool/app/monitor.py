import asyncio, datetime as dt, json, threading, time, logging
from .db import q, ex, now
from . import alerts
log = logging.getLogger("monitor")
OIDS = {"sysUpTime": "1.3.6.1.2.1.1.3.0", "sysDescr": "1.3.6.1.2.1.1.1.0", "ifNumber": "1.3.6.1.2.1.2.1.0"}
IF_OPER = "1.3.6.1.2.1.2.2.1.8"  # ifOperStatus table: 1=up 2=down

_UNREADABLE_LOGGED: set = set()
def snmp_int(v):
    """Integer from an SNMP value, or None when the device returned something that is not a number: noSuchObject /
    noSuchInstance / endOfMibView (empty string), text, hex, or a value with units. Never raises."""
    if v is None or isinstance(v, bool): return None
    if isinstance(v, int): return v
    try:
        from pysnmp.proto.rfc1905 import NoSuchObject, NoSuchInstance, EndOfMibView
        if isinstance(v, (NoSuchObject, NoSuchInstance, EndOfMibView)): return None
    except Exception: pass
    s = str(v).strip()
    if s.lstrip("-").isdigit(): return int(s)
    try: return int(v)
    except Exception: return None

def _unreadable(ip, metric, v):
    """Log once per device and metric that a value could not be read. The metric is skipped; the device is not down."""
    k = (ip, metric)
    if k in _UNREADABLE_LOGGED: return
    _UNREADABLE_LOGGED.add(k)
    log.warning("SNMP %s on %s: couldn't read %s (value %r); skipping that metric", "poll", ip, metric, str(v)[:60])

AUTH_ERRORS = ("wrongdigest", "authenticationfailure", "authenticationerror", "unknownusername", "unknownsecurityname",
               "unsupportedsecuritylevel", "decryptionerror", "unknownenginid", "unknownengineid", "notintimewindow",
               "unsupportedauthprotocol", "unsupportedprivprotocol", "noauthentication", "noencryption")
def classify_snmp_error(e) -> str:
    """'auth' when the device answered but refused the SNMPv3 login (USM / authentication / decryption errors),
    'unreadable' when MMIT could not parse a reply, else 'down' (no answer / timeout / network error)."""
    name = type(e).__name__.lower(); msg = str(e).lower().replace(" ", "")
    if any(k in name or k in msg for k in AUTH_ERRORS): return "auth"
    if isinstance(e, (ValueError, TypeError, KeyError, IndexError)): return "unreadable"
    return "down"

async def snmp_poll(ip, auth, timeout=2):
    from pysnmp.hlapi.v3arch.asyncio import (get_cmd, walk_cmd, SnmpEngine, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity)
    if auth is None:
        raise RuntimeError("SNMPv3 credentials required")
    au = auth
    eng = SnmpEngine(); tgt = await UdpTransportTarget.create((ip, 161), timeout=timeout, retries=0)
    err, status, idx, binds = await get_cmd(eng, au, tgt, ContextData(),
                                           *[ObjectType(ObjectIdentity(o)) for o in OIDS.values()])
    if err or status: raise RuntimeError(str(err or status.prettyPrint()))
    vals = {k: str(b[1]) for k, b in zip(OIDS, binds)}
    # The device answered: from here on, a value that cannot be read only skips that metric (never marks the device down).
    up = down = 0; counted = False
    try:
        async for e, s, i, bs in walk_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(IF_OPER)), lexicographicMode=False):
            if e or s: break
            for b in bs:
                n = snmp_int(b[1])
                if n is None: _unreadable(ip, "interface status", b[1]); continue
                counted = True
                if n == 1: up += 1
                else: down += 1
    except Exception as e:
        _unreadable(ip, "interface status", e)
    try: vals["ifaces"] = await if_walk(eng, au, tgt)
    except Exception as e:
        _unreadable(ip, "interface table", e); vals["ifaces"] = {}
    ticks = snmp_int(vals.get("sysUpTime"))
    if ticks is None:
        raw_up = next((b[1] for k, b in zip(OIDS, binds) if k == "sysUpTime"), None)
        ticks = _ticks_text(raw_up)
        if ticks is None: _unreadable(ip, "uptime", vals.get("sysUpTime"))
    if ticks is not None: vals["uptime"] = str(dt.timedelta(seconds=ticks // 100))
    if counted: vals["iface_up"], vals["iface_down"] = up, down
    if vals.get("ifaces"):   # only ports that are admin-up but oper-down count as down; admin-shut ports never do
        dn = down_ifaces(vals["ifaces"])
        vals["iface_down"] = len(dn); vals["down_ifaces"] = dn
        vals["iface_up"] = sum(1 for f in vals["ifaces"].values() if f.get("oper") == "up")
    vals["answered"] = True
    return vals

def _ticks_text(v):
    """Timeticks printed as text, e.g. '1:02:03.04' or '3 days, 1:02:03.04' -> hundredths of a second; else None."""
    import re
    s = str(v or "").strip()
    m = re.fullmatch(r"(?:(\d+)\s+days?,?\s*)?(?:(\d+):)?(\d+):(\d+)(?:\.(\d+))?", s)
    if not m: return None
    d, h, mi, sec, cs = m.groups()
    return ((int(d or 0) * 86400 + int(h or 0) * 3600 + int(mi) * 60 + int(sec)) * 100 + int((cs or "0").ljust(2, "0")[:2]))

IF_COLS = {"descr": "1.3.6.1.2.1.2.2.1.2", "speed32": "1.3.6.1.2.1.2.2.1.5", "admin": "1.3.6.1.2.1.2.2.1.7", "oper": "1.3.6.1.2.1.2.2.1.8",
           "in32": "1.3.6.1.2.1.2.2.1.10", "in_disc": "1.3.6.1.2.1.2.2.1.13", "in_err": "1.3.6.1.2.1.2.2.1.14", "out32": "1.3.6.1.2.1.2.2.1.16",
           "out_disc": "1.3.6.1.2.1.2.2.1.19", "out_err": "1.3.6.1.2.1.2.2.1.20", "name": "1.3.6.1.2.1.31.1.1.1.1", "in64": "1.3.6.1.2.1.31.1.1.1.6",
           "out64": "1.3.6.1.2.1.31.1.1.1.10", "high_speed": "1.3.6.1.2.1.31.1.1.1.15", "alias": "1.3.6.1.2.1.31.1.1.1.18"}
IF_STATUS = {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}

async def if_walk(eng, au, tgt, limit=512):
    """IF-MIB ifTable + ifXTable (64-bit HC counters when the device has them). Read-only GETNEXT walks."""
    from pysnmp.hlapi.v3arch.asyncio import walk_cmd, ContextData, ObjectType, ObjectIdentity
    cols = {}
    for k, oid in IF_COLS.items():
        n = 0
        async for e, s, i, bs in walk_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(oid)), lexicographicMode=False):
            if e or s: break
            for b in bs:
                idx = snmp_int(str(b[0]).rsplit(".", 1)[1])
                if idx is not None: cols.setdefault(idx, {})[k] = b[1]
            n += 1
            if n >= limit: break
    return ifaces_from_cols(cols)

def ifaces_from_cols(cols):
    out = {}
    num = lambda v: int(v) if v is not None and str(v).strip().lstrip("-").isdigit() else None
    for idx, c in cols.items():
        hc = c.get("in64") is not None and c.get("out64") is not None
        hs = num(c.get("high_speed"))
        out[idx] = dict(name=str(c.get("name") or c.get("descr") or f"if{idx}"), descr=str(c.get("descr") or ""), alias=str(c.get("alias") or ""),
                        admin=IF_STATUS.get(num(c.get("admin")), str(c.get("admin") or "")), oper=IF_STATUS.get(num(c.get("oper")), str(c.get("oper") or "")),
                        speed=hs * 1_000_000 if hs else num(c.get("speed32")), hc=hc, in_octets=num(c.get("in64") if hc else c.get("in32")),
                        out_octets=num(c.get("out64") if hc else c.get("out32")), in_err=num(c.get("in_err")), out_err=num(c.get("out_err")),
                        in_disc=num(c.get("in_disc")), out_disc=num(c.get("out_disc")))
    return out

RECOVER_SUCCESSES = 2          # good polls in a row before a Down device is Up again
REOPEN_WINDOW_MIN = 15         # down again within this many minutes of recovery: reopen the same DEVICE_DOWN alert

def _good(raw):
    try:
        d = json.loads(raw or "{}")
    except ValueError: return False
    return not d.get("down") and not d.get("snmp_error")

def _recovered_confirmed(asset_id):
    prev = q("SELECT raw FROM metrics WHERE asset_id=? AND COALESCE(rollup,0)=0 ORDER BY id DESC LIMIT ?", (asset_id, RECOVER_SUCCESSES - 1))
    return len(prev) >= RECOVER_SUCCESSES - 1 and all(_good(x["raw"]) for x in prev)

def _fire_down(a, message):
    """New DEVICE_DOWN, unless this device recovered less than REOPEN_WINDOW_MIN ago: then reopen that alert and count the repeat."""
    try:
        from .p4 import monv2 as _mv2
        if _mv2.down_parent(a["id"]) or _mv2.window_for(a.get("org_id"), a["id"]):
            alerts.fire("DEVICE_DOWN", "critical", message, asset_id=a["id"]); return   # suppression rules decide (logged there)
        prev = q("SELECT id, resolved_ts FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NOT NULL "
                 "AND resolved_ts >= datetime('now','localtime',?) ORDER BY id DESC LIMIT 1", (a["id"], f"-{REOPEN_WINDOW_MIN} minutes"), one=True)
        if prev and not q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NULL LIMIT 1", (a["id"],), one=True):
            cols = {r[1] for r in __import__("app.db", fromlist=["conn"]).conn().execute("PRAGMA table_info(alerts)")}
            if "repeat_count" in cols:
                ex("UPDATE alerts SET resolved_ts=NULL, repeat_count=COALESCE(repeat_count,0)+1 WHERE id=?", (prev["id"],))
            else:
                ex("UPDATE alerts SET resolved_ts=NULL WHERE id=?", (prev["id"],))
            return
    except Exception: log.exception("device down reopen")
    alerts.fire("DEVICE_DOWN", "critical", message, asset_id=a["id"])

def _login_failed_alert(a):
    """One open 'can't log in by SNMP' alert per device (not a DEVICE_DOWN)."""
    try:
        if q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='SNMP_LOGIN_FAILED' AND resolved_ts IS NULL LIMIT 1", (a["id"],), one=True): return
    except Exception: pass
    alerts.fire("SNMP_LOGIN_FAILED", "warning", f"Can't log in to {a['name']} ({a['ip']}) by SNMP: the device answered but refused the saved SNMPv3 login. Check the asset's SNMP login settings.", asset_id=a["id"])

AGENT_DOWN_MINUTES = 3   # agents check in every 60 s: three missed check-ins (was 5 min)
def down_message(a, source, data=None):
    """Say what actually failed: the MMIT agent went quiet (the host may be fine) vs the device did not answer."""
    if source == "agent-timeout":
        g = q("SELECT platform FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (a["id"],), one=True) if a.get("id") else None
        hint = ("the 'MMIT Agent' scheduled task (Task Scheduler, runs as SYSTEM every minute)" if g and g["platform"] == "windows"
                else "the mmit-agent launchd job" if g and g["platform"] == "macos" else "the mmit-agent service (systemctl status mmit-agent)")
        return f"Agent stopped: {a['name']} ({a['ip']}) has not checked in for {AGENT_DOWN_MINUTES}+ min. The host may still be up; check {hint}."
    err = ((data or {}).get("error") or "")[:120]
    return f"Host unreachable: {a['name']} ({a['ip']}) did not answer {source.upper() if source in ('snmp', 'api', 'ssh') else source}" + (f" ({err})" if err else "")

def down_ifaces(ifaces):
    """Sorted names of interfaces that are admin-up but oper-down. Admin-shut (admin down) ports are left out."""
    out = []
    for idx, f in (ifaces or {}).items():
        if str(f.get("admin") or "").lower() == "up" and str(f.get("oper") or "").lower() == "down":
            out.append(str(f.get("name") or f.get("descr") or f"if{idx}"))
    return sorted(set(out), key=str.lower)

_RANK = {"down": 3, "warn": 2, "up": 1}
def _ensure_check_state():
    ex("""CREATE TABLE IF NOT EXISTS asset_check_state(asset_id INTEGER NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL,
          down_ifaces TEXT, ts TEXT, PRIMARY KEY(asset_id, source))""")

def _put_check(asset_id, source, status, downs=None):
    ex("""INSERT INTO asset_check_state(asset_id, source, status, down_ifaces, ts) VALUES(?,?,?,?,?)
          ON CONFLICT(asset_id, source) DO UPDATE SET status=excluded.status, down_ifaces=excluded.down_ifaces, ts=excluded.ts""",
       (asset_id, source, status, json.dumps(downs) if downs is not None else None, now()))

def _seed_prior_warn(a, source):
    """Upgrade case: the device is warn from before per-source state existed. Keep that warn as an SNMP warn."""
    if a["status"] == "warn" and source != "snmp" and not q("SELECT 1 FROM asset_check_state WHERE asset_id=?", (a["id"],), one=True):
        ex("INSERT OR IGNORE INTO asset_check_state(asset_id, source, status, ts) VALUES(?, 'snmp', 'warn', ?)", (a["id"], now()))

def _worst(asset_id, fallback):
    rows = q("SELECT status FROM asset_check_state WHERE asset_id=?", (asset_id,))
    return max((r["status"] for r in rows if r["status"] in _RANK), key=lambda x: _RANK[x], default=fallback)

def record(asset_id, source, data):
    """Common ingest path for SNMP results, agents, and simulated data."""
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    if not a: return None
    data = dict(data); ifaces = data.pop("ifaces", None)
    if ifaces and "down_ifaces" not in data:
        dn = down_ifaces(ifaces); data["down_ifaces"] = dn; data["iface_down"] = len(dn)
    downs = data.get("down_ifaces")
    cpu, mem, disk = data.get("cpu"), data.get("mem"), data.get("disk")
    status = "up"; br = []; ibr = []
    try:
        from .p4 import monv2 as _mv
    except Exception: _mv = None
    if _mv:
        try:
            if ifaces: _mv.ingest_ifaces(asset_id, ifaces)
            br = _mv.breaches(a, data); ibr = _mv.iface_breaches(a) if ifaces else []
        except Exception: log.exception("threshold rules"); br = [(m, "warn", v, {"warn": 90, "consecutive": 1}) for m, v in (("cpu", cpu), ("mem", mem), ("disk", disk)) if v is not None and v >= 90]
    else: br = [(m, "warn", v, {"warn": 90, "consecutive": 1}) for m, v in (("cpu", cpu), ("mem", mem), ("disk", disk)) if v is not None and v >= 90]
    if br or ibr or (data.get("iface_down") or 0) > 0: status = "warn"
    snmp_err = data.get("snmp_error") if source == "snmp" else None
    if snmp_err:   # login refused, or reply unreadable: keep the current status, never Down from this
        status = a["status"] if a["status"] in ("up", "warn", "down", "unknown") else "unknown"
        if status is None: status = "unknown"
    elif not data.get("down") and a["status"] == "down":
        # recovered only after RECOVER_SUCCESSES consecutive good polls
        if not _recovered_confirmed(asset_id): status = "down"
    if data.get("down"):
        status = "down"
        if _mv and a["status"] != "down" and source != "agent-timeout":   # agent timeout already means 3 missed check-ins
            try:
                if not _mv.down_confirmed(a, data): status = a["status"] if a["status"] in ("up", "warn") else "up"
            except Exception: log.exception("device_down rule")
    # Device status = worst of each source's latest check, so an API/SSH/agent "up" never clears a warn that SNMP
    # raised for down interfaces; only a later SNMP poll with those interfaces healthy does.
    # Down / recovery damping above is unchanged: while the result is Down (or still recovering) it wins as before.
    if not snmp_err:
        try:
            _ensure_check_state()
            src = "agent" if source == "agent-timeout" else source
            _seed_prior_warn(a, src)
            if data.get("down"):
                if status == "down": _put_check(asset_id, src, "down")   # confirmed down; an unconfirmed miss changes nothing
            elif status in ("up", "warn"):
                own = "warn" if (br or ibr or (data.get("iface_down") or 0) > 0) else "up"
                if src == "snmp":
                    try: _prev_snmp = q("SELECT down_ifaces FROM asset_check_state WHERE asset_id=? AND source='snmp'", (asset_id,), one=True)
                    except Exception: _prev_snmp = None
                _put_check(asset_id, src, own, downs if src == "snmp" else None)
                # the device answered this check: a Down recorded by another source no longer describes it
                ex("DELETE FROM asset_check_state WHERE asset_id=? AND status='down' AND source<>?", (asset_id, src))
                status = _worst(asset_id, own)
            # else: still Down while waiting for RECOVER_SUCCESSES good polls
        except Exception: log.exception("per-source check state")
    ex("""UPDATE assets SET status=?, last_seen=COALESCE(?, last_seen), cpu=COALESCE(?,cpu), mem=COALESCE(?,mem), disk=COALESCE(?,disk),
          uptime=COALESCE(?,uptime), iface_up=COALESCE(?,iface_up), iface_down=COALESCE(?,iface_down) WHERE id=?""",
       (status, None if data.get("down") else now(), cpu, mem, disk, data.get("uptime"), data.get("iface_up"), data.get("iface_down"), asset_id))
    ex("INSERT INTO metrics(asset_id,ts,source,cpu,mem,disk,raw) VALUES(?,?,?,?,?,?,?)", (asset_id, now(), source, cpu, mem, disk, json.dumps(data)[:2000]))
    if source == "snmp":
        try: ex("UPDATE assets SET snmp_login_failed=? WHERE id=?", (1 if snmp_err == "auth" else 0, asset_id))
        except Exception: log.exception("snmp login flag")
    if status == "down" and a["status"] != "down": _fire_down(a, down_message(a, source, data))
    if snmp_err == "auth": _login_failed_alert(a)
    elif source == "snmp" and not snmp_err and not data.get("down"):
        try: ex("UPDATE alerts SET resolved_ts=? WHERE asset_id=? AND kind='SNMP_LOGIN_FAILED' AND resolved_ts IS NULL", (now(), asset_id))
        except Exception: pass
    if status != "down" and a["status"] == "down":   # recovery: say so, resolve the open DOWN alert(s), note any linked incident
        try:
            from .p4 import opsloop; opsloop.on_recovered(a, source)
        except Exception: log.exception("recovery hook")
    changed_set = False; _prev_snmp = locals().get("_prev_snmp")
    if status == "warn" and a["status"] == "warn" and source == "snmp" and downs is not None:
        try:
            prev = _prev_snmp
        except Exception: prev = None
        changed_set = bool(prev and prev.get("down_ifaces") is not None and json.loads(prev["down_ifaces"]) != list(downs))
    if status == "warn" and (a["status"] == "up" or changed_set):
        crit = any(l == "crit" for _, l, _, _ in br) or any(l == "crit" for l, _ in ibr)
        if (br or ibr) and _mv: msg = (_mv.describe(a, br) if br else a["name"] + ":") + ("; " if br and ibr else " ") + "; ".join(t for _, t in ibr)
        elif downs: msg = f"{a['name']}: interface(s) down: {', '.join(downs)}"
        else: msg = f"{a['name']} threshold/interface warning: {data}"
        # stable duplicate key: asset + kind + sorted down-interface set (+ threshold breaches); no uptime/counters/timestamps
        key = "DEVICE_WARN|%s|%s|%s" % (asset_id, ",".join(downs or []), ";".join(sorted(f"{m}:{l}" for m, l, _, _ in br)) + ";" + ";".join(sorted(t for _, t in ibr)))
        alerts.fire("DEVICE_WARN", "critical" if crit else "warning", msg.strip(), asset_id=asset_id, dedupe_key=key)
    return status

def poll_asset(a):
    from . import snmpv3
    from .agents import snmp_auth_obj
    cfg = snmpv3.asset_cfg(a)
    if not cfg:
        return None  # never poll with a leftover v2c community
    try:
        au = snmp_auth_obj(cfg)
    except Exception as e:   # the saved login itself cannot be used: a login problem, not an outage
        return record(a["id"], "snmp", {"snmp_error": "login", "error": str(e)[:200]})
    try:
        vals = asyncio.run(snmp_poll(a["ip"], au))
    except Exception as e:
        kind = classify_snmp_error(e)
        if kind == "auth":   # answered, but the login was refused: not an outage
            return record(a["id"], "snmp", {"snmp_error": "auth", "error": str(e)[:200]})
        if kind == "unreadable":   # MMIT could not read the reply; not proof the device is down
            _unreadable(a.get("ip"), "poll reply", e)
            return record(a["id"], "snmp", {"snmp_error": "unreadable", "answered": True, "error": str(e)[:200]})
        return record(a["id"], "snmp", {"down": True, "error": str(e)[:200]})
    try:
        return record(a["id"], "snmp", vals)
    except Exception as e:
        log.exception("recording SNMP poll for asset %s failed: %s", a.get("id"), e)
        return None

def _demo_mode_on():
    """True only on the hosted public demo (MMIT_DEMO_MODE=1). Builds without the optional demo module are never in demo mode."""
    try:
        from .demo_mode import is_demo_mode
    except ImportError:
        return False
    try:
        return bool(is_demo_mode())
    except Exception:
        return False

def sweep():
    # Hosted demo: keep the seeded Up/Warning/Down states; no active SNMP/agentless polling and no stale-agent down sweep.
    demo = _demo_mode_on()
    for a in ([] if demo else q("SELECT * FROM assets WHERE snmp_v3 IS NOT NULL AND snmp_v3!='' AND demo=0")):
        poll_asset(a)
    # Also poll assets that only have a tenant SNMPv3 vault profile
    for a in ([] if demo else q("SELECT * FROM assets WHERE (snmp_v3 IS NULL OR snmp_v3='') AND snmp_cred_id IS NOT NULL AND demo=0")):
        poll_asset(a)
    try:
        if not demo:
            from .agentless import poll_all; poll_all()
    except Exception as e: log.exception("agentless: %s", e)
    # agents that stopped reporting for 5 min => down
    for a in ([] if demo else q("SELECT * FROM assets WHERE demo=0 AND status!='down' AND (id IN (SELECT asset_id FROM agents WHERE revoked=0) OR EXISTS(SELECT 1 FROM metrics m WHERE m.asset_id=assets.id AND m.source='agent')) AND last_seen < datetime('now','localtime',?)", (f'-{AGENT_DOWN_MINUTES} minutes',))):
        record(a["id"], "agent-timeout", {"down": True})
    try:
        from .p4 import milestones as _ms
        eol_by_engine = _ms.covers("eol")
    except Exception: eol_by_engine = False
    for a in ([] if eol_by_engine else q("SELECT * FROM assets WHERE eol_date IS NOT NULL AND eol_date!='' AND eol_date <= date('now','+90 days')")):   # milestone reminders own EOL when on
        alerts.fire("EOL", "warning", f"{a['name']} {a['vendor']} {a['model']} (S/N {a['serial']}) EOL {a['eol_date']} - replacement cost est ${a['cost'] or 0:,.0f}")

def start_background(interval=60):
    def loop():
        while True:
            try: sweep()
            except Exception as e: log.exception("sweep failed: %s", e)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True).start()
