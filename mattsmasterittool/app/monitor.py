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
    ticks = int(vals["sysUpTime"]); vals["uptime"] = str(dt.timedelta(seconds=ticks // 100))
    vals["iface_up"], vals["iface_down"] = up, down
    return vals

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
    cpu, mem, disk = data.get("cpu"), data.get("mem"), data.get("disk")
    status = "up"
    if any(v is not None and v >= 90 for v in (cpu, mem, disk)) or (data.get("iface_down") or 0) > 0: status = "warn"
    if data.get("down"): status = "down"
    ex("""UPDATE assets SET status=?, last_seen=COALESCE(?, last_seen), cpu=COALESCE(?,cpu), mem=COALESCE(?,mem), disk=COALESCE(?,disk),
          uptime=COALESCE(?,uptime), iface_up=COALESCE(?,iface_up), iface_down=COALESCE(?,iface_down) WHERE id=?""",
       (status, None if data.get("down") else now(), cpu, mem, disk, data.get("uptime"), data.get("iface_up"), data.get("iface_down"), asset_id))
    ex("INSERT INTO metrics(asset_id,ts,source,cpu,mem,disk,raw) VALUES(?,?,?,?,?,?,?)", (asset_id, now(), source, cpu, mem, disk, json.dumps(data)[:2000]))
    if status == "down" and a["status"] != "down": alerts.fire("DEVICE_DOWN", "critical", down_message(a, source, data), asset_id=asset_id)
    if status != "down" and a["status"] == "down":   # recovery: say so, resolve the open DOWN alert(s), note any linked incident
        try:
            from .p4 import opsloop; opsloop.on_recovered(a, source)
        except Exception: log.exception("recovery hook")
    if status == "warn" and a["status"] == "up": alerts.fire("DEVICE_WARN", "warning", f"{a['name']} threshold/interface warning: {data}")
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
    for a in q("SELECT * FROM assets WHERE eol_date IS NOT NULL AND eol_date!='' AND eol_date <= date('now','+90 days')"):
        alerts.fire("EOL", "warning", f"{a['name']} {a['vendor']} {a['model']} (S/N {a['serial']}) EOL {a['eol_date']} - replacement cost est ${a['cost'] or 0:,.0f}")

def start_background(interval=60):
    def loop():
        while True:
            try: sweep()
            except Exception as e: log.exception("sweep failed: %s", e)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True).start()
