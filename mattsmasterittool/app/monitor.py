import asyncio, datetime as dt, json, threading, time, logging
from .db import q, ex, now
from . import alerts
log = logging.getLogger("monitor")
OIDS = {"sysUpTime": "1.3.6.1.2.1.1.3.0", "sysDescr": "1.3.6.1.2.1.1.1.0", "ifNumber": "1.3.6.1.2.1.2.1.0"}
IF_OPER = "1.3.6.1.2.1.2.2.1.8"  # ifOperStatus table: 1=up 2=down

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
    up = down = 0
    async for e, s, i, bs in walk_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(IF_OPER)), lexicographicMode=False):
        if e or s: break
        for b in bs:
            if int(b[1]) == 1: up += 1
            else: down += 1
    vals["ifaces"] = await if_walk(eng, au, tgt)
    ticks = int(vals["sysUpTime"]); vals["uptime"] = str(dt.timedelta(seconds=ticks // 100))
    vals["iface_up"], vals["iface_down"] = up, down
    return vals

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
                cols.setdefault(int(str(b[0]).rsplit(".", 1)[1]), {})[k] = b[1]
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

def record(asset_id, source, data):
    """Common ingest path for SNMP results, agents, and simulated data."""
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    if not a: return None
    data = dict(data); ifaces = data.pop("ifaces", None)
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
    if data.get("down"):
        status = "down"
        if _mv and a["status"] != "down":
            try:
                if not _mv.down_confirmed(a, data): status = a["status"] if a["status"] in ("up", "warn") else "up"
            except Exception: log.exception("device_down rule")
    ex("""UPDATE assets SET status=?, last_seen=COALESCE(?, last_seen), cpu=COALESCE(?,cpu), mem=COALESCE(?,mem), disk=COALESCE(?,disk),
          uptime=COALESCE(?,uptime), iface_up=COALESCE(?,iface_up), iface_down=COALESCE(?,iface_down) WHERE id=?""",
       (status, None if data.get("down") else now(), cpu, mem, disk, data.get("uptime"), data.get("iface_up"), data.get("iface_down"), asset_id))
    ex("INSERT INTO metrics(asset_id,ts,source,cpu,mem,disk,raw) VALUES(?,?,?,?,?,?,?)", (asset_id, now(), source, cpu, mem, disk, json.dumps(data)[:2000]))
    if status == "down" and a["status"] != "down": alerts.fire("DEVICE_DOWN", "critical", down_message(a, source, data), asset_id=asset_id)
    if status != "down" and a["status"] == "down":   # recovery: say so, resolve the open DOWN alert(s), note any linked incident
        try:
            from .p4 import opsloop; opsloop.on_recovered(a, source)
        except Exception: log.exception("recovery hook")
    if status == "warn" and a["status"] == "up":
        crit = any(l == "crit" for _, l, _, _ in br) or any(l == "crit" for l, _ in ibr)
        if (br or ibr) and _mv: msg = (_mv.describe(a, br) if br else a["name"] + ":") + ("; " if br and ibr else " ") + "; ".join(t for _, t in ibr)
        else: msg = f"{a['name']} threshold/interface warning: {data}"
        alerts.fire("DEVICE_WARN", "critical" if crit else "warning", msg.strip(), asset_id=asset_id)
    return status

def poll_asset(a):
    from . import snmpv3
    from .agents import snmp_auth_obj
    cfg = snmpv3.asset_cfg(a)
    if not cfg:
        return None  # never poll with a leftover v2c community
    try:
        au = snmp_auth_obj(cfg)
        vals = asyncio.run(snmp_poll(a["ip"], au))
        return record(a["id"], "snmp", vals)
    except Exception as e:
        return record(a["id"], "snmp", {"down": True, "error": str(e)[:200]})

def sweep():
    for a in q("SELECT * FROM assets WHERE snmp_v3 IS NOT NULL AND snmp_v3!='' AND demo=0"):
        poll_asset(a)
    # Also poll assets that only have a tenant SNMPv3 vault profile
    for a in q("SELECT * FROM assets WHERE (snmp_v3 IS NULL OR snmp_v3='') AND snmp_cred_id IS NOT NULL AND demo=0"):
        poll_asset(a)
    try:
        from .agentless import poll_all; poll_all()
    except Exception as e: log.exception("agentless: %s", e)
    # agents that stopped reporting for 5 min => down
    for a in q("SELECT * FROM assets WHERE demo=0 AND status!='down' AND (id IN (SELECT asset_id FROM agents WHERE revoked=0) OR EXISTS(SELECT 1 FROM metrics m WHERE m.asset_id=assets.id AND m.source='agent')) AND last_seen < datetime('now','localtime',?)", (f'-{AGENT_DOWN_MINUTES} minutes',)):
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
