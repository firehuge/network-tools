"""SNMP trap classification and wire helpers for the native trap receiver (B-71). Pure functions: no database, no sockets.

classify() maps a trap's snmpTrapOID (plus its variable bindings) to one of six alert families:
link, reboot, auth, ha, ipsec, power. Each known notification carries a state:
  problem  opens (or re-confirms) an alert for its key
  clear    resolves the open alert for the same key
  event    one-shot notification (reboot, auth failure, HA failover): alerts once per window, never clears itself
Anything the catalogue does not know is stored as an info event (classify returns None); it never raises an alert.

Every OID below was checked against the published MIB (SNMPv2-MIB, IF-MIB, UPS-MIB RFC 1628, VRRP-MIB, VRRPV3-MIB, DISMAN-EVENT-MIB,
NET-SNMP-AGENT-MIB, CISCO-IPSEC-FLOW-MONITOR-MIB, CISCO-HSRP-MIB, CISCO-ENVMON-MIB, CISCO-ENTITY-FRU-CONTROL-MIB, FORTINET-FORTIGATE-MIB,
PAN-TRAPS, JUNIPER-MIB, JUNIPER-IPSEC-FLOW-MON-MIB, JUNIPER-CHASSIS-CLUSTER-MIB). The 'mib' field names the source MIB of each entry.
"""
from __future__ import annotations
import re
import time
from dataclasses import dataclass

SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
IF_INDEX = "1.3.6.1.2.1.2.2.1.1"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"

FAMILIES = ("link", "reboot", "auth", "ha", "ipsec", "power")
FAMILY_LABEL = {"link": "Link up/down", "reboot": "Reboot", "auth": "Authentication failure", "ha": "High-availability failover", "ipsec": "VPN (IPsec) tunnel", "power": "Power / UPS",
                "unknown": "Other (logged only)"}
ALERT_KIND = {"link": "TRAP_LINK_DOWN", "reboot": "TRAP_REBOOT", "auth": "TRAP_AUTH_FAILURE", "ha": "TRAP_HA_FAILOVER", "ipsec": "TRAP_IPSEC_DOWN", "power": "TRAP_POWER"}
# one-shot families: seconds during which a repeat of the same event only bumps a counter
EVENT_WINDOW = {"reboot": 600, "auth": 3600, "ha": 300}

def _n(oid: str) -> str:
    return str(oid).strip().lstrip(".")

@dataclass(frozen=True)
class Rule:
    oid: str
    family: str
    state: str          # problem | clear | event
    name: str           # MIB notification name
    vendor: str         # "standard" or the vendor family
    mib: str
    severity: str = "warning"
    what: str = ""      # plain-English phrase for the alert text
    key: str = ""       # how to pick the instance: "ifindex" | "tunnel" | "inst" | "" (one per device)
    flag: str = ""      # value test applied to the first matching status varbind, see _status_state

def _r(*a, **k) -> Rule:
    return Rule(*a, **k)

RULES: list[Rule] = [
    # ---- standard
    _r("1.3.6.1.6.3.1.1.5.1", "reboot", "event", "coldStart", "standard", "SNMPv2-MIB", "warning", "restarted (cold start)"),
    _r("1.3.6.1.6.3.1.1.5.2", "reboot", "event", "warmStart", "standard", "SNMPv2-MIB", "warning", "restarted (warm start)"),
    _r("1.3.6.1.6.3.1.1.5.3", "link", "problem", "linkDown", "standard", "IF-MIB", "warning", "link down", "ifindex"),
    _r("1.3.6.1.6.3.1.1.5.4", "link", "clear", "linkUp", "standard", "IF-MIB", "info", "link up", "ifindex"),
    _r("1.3.6.1.6.3.1.1.5.5", "auth", "event", "authenticationFailure", "standard", "SNMPv2-MIB", "warning", "received an SNMP request that failed authentication"),
    # net-snmp (pfSense net-snmp package, Linux hosts)
    _r("1.3.6.1.4.1.8072.4.0.1", "reboot", "event", "nsNotifyStart", "net-snmp", "NET-SNMP-AGENT-MIB", "warning", "SNMP agent started"),
    _r("1.3.6.1.4.1.8072.4.0.3", "reboot", "event", "nsNotifyRestart", "net-snmp", "NET-SNMP-AGENT-MIB", "warning", "SNMP agent restarted"),
    # ---- HA / first-hop redundancy
    _r("1.3.6.1.2.1.68.0.1", "ha", "event", "vrrpTrapNewMaster", "standard", "VRRP-MIB", "warning", "VRRP new master elected"),
    _r("1.3.6.1.2.1.207.0.1", "ha", "event", "vrrpv3NewMaster", "standard", "VRRPV3-MIB", "warning", "VRRP new master elected"),
    _r("1.3.6.1.4.1.9.9.106.2.0.1", "ha", "event", "cHsrpStateChange", "Cisco", "CISCO-HSRP-MIB", "warning", "HSRP state changed"),
    _r("1.3.6.1.4.1.12356.101.2.0.401", "ha", "event", "fgTrapHaSwitch", "Fortinet", "FORTINET-FORTIGATE-MIB", "warning", "HA cluster member switched"),
    _r("1.3.6.1.4.1.12356.101.2.0.402", "ha", "event", "fgTrapHaStateChange", "Fortinet", "FORTINET-FORTIGATE-MIB", "warning", "HA state changed"),
    _r("1.3.6.1.4.1.12356.101.2.0.403", "ha", "event", "fgTrapHaHBFail", "Fortinet", "FORTINET-FORTIGATE-MIB", "critical", "HA heartbeat failed"),
    _r("1.3.6.1.4.1.12356.101.2.0.404", "ha", "problem", "fgTrapHaMemberDown", "Fortinet", "FORTINET-FORTIGATE-MIB", "critical", "HA member down", "inst"),
    _r("1.3.6.1.4.1.12356.101.2.0.405", "ha", "clear", "fgTrapHaMemberUp", "Fortinet", "FORTINET-FORTIGATE-MIB", "info", "HA member up", "inst"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.800", "ha", "event", "panHAPreemptTrap", "PAN-OS", "PAN-TRAPS", "warning", "HA preempt"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.801", "ha", "event", "panHAStateChangeTrap", "PAN-OS", "PAN-TRAPS", "warning", "HA state changed"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.807", "ha", "event", "panHAConnectChangeTrap", "PAN-OS", "PAN-TRAPS", "warning", "HA link to peer changed"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.808", "ha", "problem", "panHAPathMonitorDownTrap", "PAN-OS", "PAN-TRAPS", "critical", "HA path monitor down", "inst"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.811", "ha", "clear", "panHAPathMonitorUpTrap", "PAN-OS", "PAN-TRAPS", "info", "HA path monitor up", "inst"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.809", "ha", "problem", "panHALinkMonitorDownTrap", "PAN-OS", "PAN-TRAPS", "critical", "HA link monitor down", "inst"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.812", "ha", "clear", "panHALinkMonitorUpTrap", "PAN-OS", "PAN-TRAPS", "info", "HA link monitor up", "inst"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.827", "ha", "event", "panHAPeerSplitBrainTrap", "PAN-OS", "PAN-TRAPS", "critical", "HA split brain"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.828", "ha", "event", "panHASplitBrainTrap", "PAN-OS", "PAN-TRAPS", "critical", "HA split brain"),
    _r("1.3.6.1.4.1.2636.3.39.1.14.1.0.1", "ha", "event", "jnxJsChassisClusterSwitchover", "Junos", "JUNIPER-CHASSIS-CLUSTER-MIB", "warning", "chassis cluster switchover"),
    # ---- IPsec
    _r("1.3.6.1.4.1.12356.101.2.0.301", "ipsec", "clear", "fgTrapVpnTunUp", "Fortinet", "FORTINET-FORTIGATE-MIB", "info", "IPsec tunnel up", "tunnel"),
    _r("1.3.6.1.4.1.12356.101.2.0.302", "ipsec", "problem", "fgTrapVpnTunDown", "Fortinet", "FORTINET-FORTIGATE-MIB", "critical", "IPsec tunnel down", "tunnel"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.1746", "ipsec", "clear", "panVPNTunnelStatusUpTrap", "PAN-OS", "PAN-TRAPS", "info", "IPsec tunnel up", "tunnel"),
    _r("1.3.6.1.4.1.25461.2.1.3.2.0.1747", "ipsec", "problem", "panVPNTunnelStatusDownTrap", "PAN-OS", "PAN-TRAPS", "critical", "IPsec tunnel down", "tunnel"),
    _r("1.3.6.1.4.1.2636.3.52.1.0.0.1", "ipsec", "problem", "jnxIkePeerDown", "Junos", "JUNIPER-IPSEC-FLOW-MON-MIB", "critical", "IKE peer down", "tunnel"),
    _r("1.3.6.1.4.1.2636.3.52.1.0.0.2", "ipsec", "problem", "jnxIkePeerIPSecTunnelDown", "Junos", "JUNIPER-IPSEC-FLOW-MON-MIB", "critical", "IPsec tunnel down", "tunnel"),
    _r("1.3.6.1.4.1.9.9.171.2.0.1", "ipsec", "clear", "cikeTunnelStart", "Cisco", "CISCO-IPSEC-FLOW-MONITOR-MIB", "info", "IKE tunnel up", "tunnel"),
    _r("1.3.6.1.4.1.9.9.171.2.0.2", "ipsec", "problem", "cikeTunnelStop", "Cisco", "CISCO-IPSEC-FLOW-MONITOR-MIB", "critical", "IKE tunnel down", "tunnel"),
    _r("1.3.6.1.4.1.9.9.171.2.0.7", "ipsec", "clear", "cipSecTunnelStart", "Cisco", "CISCO-IPSEC-FLOW-MONITOR-MIB", "info", "IPsec tunnel up", "tunnel"),
    _r("1.3.6.1.4.1.9.9.171.2.0.8", "ipsec", "problem", "cipSecTunnelStop", "Cisco", "CISCO-IPSEC-FLOW-MONITOR-MIB", "critical", "IPsec tunnel down", "tunnel"),
    # ---- power / PSU / UPS
    _r("1.3.6.1.2.1.33.2.1", "power", "problem", "upsTrapOnBattery", "standard", "UPS-MIB", "critical", "UPS is on battery power", "inst"),
    _r("1.3.6.1.4.1.2636.4.1.1", "power", "problem", "jnxPowerSupplyFailure", "Junos", "JUNIPER-MIB", "critical", "power supply failed", "inst"),
    _r("1.3.6.1.4.1.2636.4.2.1", "power", "clear", "jnxPowerSupplyOK", "Junos", "JUNIPER-MIB", "info", "power supply OK", "inst"),
    _r("1.3.6.1.4.1.9.9.13.3.0.5", "power", "problem", "ciscoEnvMonRedundantSupplyNotification", "Cisco", "CISCO-ENVMON-MIB", "critical", "redundant power supply fault", "inst"),
    _r("1.3.6.1.4.1.9.9.13.3.0.9", "power", "problem", "ciscoEnvMonSuppStatusChangeNotif", "Cisco", "CISCO-ENVMON-MIB", "critical", "power supply status changed", "inst", "envmon"),
    _r("1.3.6.1.4.1.9.9.117.2.0.2", "power", "problem", "cefcPowerStatusChange", "Cisco", "CISCO-ENTITY-FRU-CONTROL-MIB", "critical", "power status changed", "inst", "cefcpower"),
]
# net-snmp DISMAN-EVENT-MIB mteTriggerFired/Rising/Falling are site-defined thresholds: stored as info events, not classified.

# UPS-MIB alarm table: upsTrapAlarmEntryAdded / Removed carry upsAlarmDescr = one of the well-known alarm OIDs (RFC 1628)
UPS_ALARM_ADDED = "1.3.6.1.2.1.33.2.3"
UPS_ALARM_REMOVED = "1.3.6.1.2.1.33.2.4"
UPS_ALARM_DESCR = "1.3.6.1.2.1.33.1.6.2.1.3"
UPS_ALARMS = {"1.3.6.1.2.1.33.1.6.3.1": "UPS battery bad", "1.3.6.1.2.1.33.1.6.3.2": "UPS is on battery power", "1.3.6.1.2.1.33.1.6.3.3": "UPS battery is low",
              "1.3.6.1.2.1.33.1.6.3.4": "UPS battery is depleted", "1.3.6.1.2.1.33.1.6.3.6": "UPS input power bad", "1.3.6.1.2.1.33.1.6.3.7": "UPS output bad",
              "1.3.6.1.2.1.33.1.6.3.13": "UPS charger failed", "1.3.6.1.2.1.33.1.6.3.16": "UPS fan failure", "1.3.6.1.2.1.33.1.6.3.17": "UPS fuse failure",
              "1.3.6.1.2.1.33.1.6.3.18": "UPS general fault", "1.3.6.1.2.1.33.1.6.3.20": "UPS communications lost"}

_BY_OID = {_n(r.oid): r for r in RULES}

def vendors() -> list[str]:
    return sorted({r.vendor for r in RULES} - {"standard"}, key=str.casefold)

def catalogue() -> list[dict]:
    """The documented table for docs and the log page: one dict per recognised notification, ordered by family then vendor."""
    rows = [{"oid": r.oid, "name": r.name, "vendor": r.vendor, "mib": r.mib, "family": r.family, "state": r.state} for r in RULES]
    for oid, nm, st in ((UPS_ALARM_ADDED, "upsTrapAlarmEntryAdded", "problem"), (UPS_ALARM_REMOVED, "upsTrapAlarmEntryRemoved", "clear")):
        rows.append({"oid": oid, "name": nm, "vendor": "standard", "mib": "UPS-MIB", "family": "power", "state": st})
    return sorted(rows, key=lambda r: (FAMILIES.index(r["family"]), r["vendor"].casefold(), r["name"]))

# ---------------------------------------------------------------- value helpers
def _octets(b: bytes):
    try:
        s = b.decode("utf-8")
        if s.isprintable(): return s
    except UnicodeDecodeError: pass
    return "0x" + b.hex()

_INT_TYPES = {"Integer", "Integer32", "Unsigned32", "Counter32", "Counter64", "Gauge32", "TimeTicks"}
def plain(v) -> object:
    """pysnmp value -> int | str. Octet strings that are printable text become text; others become 0x.. hex."""
    if v is None: return ""
    if isinstance(v, (bool, int, float)): return int(v)
    if isinstance(v, (bytes, bytearray)): return _octets(bytes(v))
    cn = type(v).__name__
    if cn == "IpAddress": return v.prettyPrint()
    if hasattr(v, "asOctets"): return _octets(bytes(v.asOctets()))
    if cn in _INT_TYPES:
        try: return int(v)
        except Exception: pass
    if hasattr(v, "prettyPrint"): return v.prettyPrint()
    return str(v)

def varbinds(pairs) -> list[tuple[str, object]]:
    """Accept [(oid, value)], [{"oid":..,"value":..}] or {oid: value}; return [(normalized oid, plain value)]."""
    out: list[tuple[str, object]] = []
    if isinstance(pairs, dict): pairs = list(pairs.items())
    for p in pairs or []:
        if isinstance(p, dict): o, v = p.get("oid"), p.get("value")
        else: o, v = p[0], p[1]
        if o is None: continue
        out.append((_n(str(o)), plain(v)))
    return out

def _find(vbs, prefix):
    pre = _n(prefix) + "."
    return [(o, v) for o, v in vbs if o.startswith(pre) or o == _n(prefix)]

def trap_oid(vbs) -> str | None:
    for o, v in vbs:
        if o == SNMP_TRAP_OID: return _n(str(v))
    return None

def lookup(oid: str) -> Rule | None:
    oid = _n(oid)
    if oid in _BY_OID: return _BY_OID[oid]
    head, _, last = oid.rpartition(".")
    if head.endswith(".0") and (_n(head[:-2]) + "." + last) in _BY_OID: return _BY_OID[_n(head[:-2]) + "." + last]   # enterprise.0.N sent for a catalogue enterprise.N
    if last.isdigit() and head:
        alt = head + ".0." + last   # catalogue stores the v2 form 'x.0.N' but the agent sent v1-style 'x.N'
        if alt in _BY_OID: return _BY_OID[alt]
    if oid.startswith("1.3.6.1.2.1.33.2.0."):    # UPS-MIB v1-style traps: upsTraps.0.N
        return _BY_OID.get("1.3.6.1.2.1.33.2." + oid.rsplit(".", 1)[1])
    return None

def _text(v) -> str:
    return str(v).strip()[:80]

def _instance(vbs, skip=()) -> str:
    """The OID instance suffix of the first non-meta varbind (ifIndex, entity index, tunnel index)."""
    for o, v in vbs:
        if o in (SNMP_TRAP_OID, SYS_UPTIME) or o.startswith("1.3.6.1.6.3.1.1.4.3"): continue
        if any(o.startswith(s) for s in skip): continue
        return o
    return ""

# Vendor varbinds that carry the tunnel's own name. PAN-OS system-log traps lead with receive time and serial number (panReceiveTime,
# panSerial, ...), so the first-string fallback below would key every PAN trap differently and put the serial in the alert text.
PAN_SYS = "1.3.6.1.4.1.25461.2.1.3.1."
PAN_EVENT_ID, PAN_OBJECT, PAN_DESCR = PAN_SYS + "300", PAN_SYS + "301", PAN_SYS + "304"
_PAN_HEADER = tuple(PAN_SYS + c for c in ("2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "302", "303"))
TUNNEL_NAME_OIDS = (PAN_OBJECT, "1.3.6.1.4.1.12356.101.12.2.2.1.2")   # panSystemObject; FortiGate fgVpnTunEntPhase1Name

def _tunnel_name(vbs) -> str:
    """Best readable name for a tunnel: a vendor name varbind, else the first printable string varbind that is not boilerplate."""
    for pref in TUNNEL_NAME_OIDS:
        for o, v in vbs:
            if (o == pref or o.startswith(pref + ".")) and isinstance(v, str) and v.strip(): return _text(v)
    names = []
    for o, v in vbs:
        if o in (SNMP_TRAP_OID, SYS_UPTIME) or not isinstance(v, str) or not v or v.startswith("0x"): continue
        if o.startswith("1.3.6.1.6.3.1.1.4.3") or o.startswith(_PAN_HEADER) or o.startswith(PAN_DESCR) or o.startswith(PAN_EVENT_ID): continue
        names.append(v)
    if not names: return "any"
    return _text(names[0] if len(names) == 1 else " / ".join(names[:2]))

def describe(vbs_in) -> str:
    """Readable one-liner for a notification MMIT does not alert on, from what the vendor put in it ('' when nothing useful).
    PAN-OS system-log traps carry the event ID, object and description (panSystemEventId/Object/Description)."""
    vbs = varbinds(vbs_in)
    get = lambda pre: next((str(v).strip() for o, v in vbs if (o == pre or o.startswith(pre + ".")) and isinstance(v, str) and str(v).strip()), "")
    ev = get(PAN_EVENT_ID)
    if ev:
        obj, d = get(PAN_OBJECT), get(PAN_DESCR)
        return (f"PAN-OS event {ev}" + (f" ({obj})" if obj else "") + (f": {d}" if d else ""))[:240]
    return ""

def _ifindex(vbs) -> tuple[str, str]:
    idx = ""; name = ""
    for o, v in vbs:
        for col in (IF_INDEX, IF_DESCR, IF_NAME, IF_OPER, IF_ADMIN):
            if o.startswith(col + "."):
                idx = idx or o[len(col) + 1:]
                if col in (IF_DESCR, IF_NAME) and isinstance(v, str): name = name or _text(v)
    if not idx:
        for o, v in vbs:
            if o.startswith(IF_INDEX + ".") or o == IF_INDEX: idx = str(v)
    return idx, name

# CiscoEnvMonState: 1 normal, 2 warning, 3 critical, 4 shutdown, 5 notPresent, 6 notFunctioning. cefcFRUPowerOperStatus: 2 = on.
def _status_state(rule: Rule, vbs) -> str:
    if rule.flag == "envmon":
        for o, v in vbs:
            if o.startswith("1.3.6.1.4.1.9.9.13.1.5.1.3.") and isinstance(v, int): return "clear" if v == 1 else "problem"
    if rule.flag == "cefcpower":
        for o, v in vbs:
            if o.startswith("1.3.6.1.4.1.9.9.117.1.1.2.1.2.") and isinstance(v, int): return "clear" if v == 2 else "problem"
    return rule.state

# PAN-OS system-log IKE/IPsec events, forwarded as traps by a log forwarding profile. PAN-OS sends panVPNTunnelStatusDown/Up only when tunnel
# monitoring is on, so without it these events are the only sign that an IPsec SA went away. The delete events are held as pending by the
# receiver (traprx) because a rekey deletes and re-installs the SA within seconds; see traprx._pan_event.
PAN_PENDING_EVENTS = ("ipsec-key-delete",)
def pan_event(vbs_in) -> dict | None:
    """Classify a PAN-OS system-log IKE/IPsec event by its panSystemEventId. Returns None for any other trap.
    pan_action: pending (SA deleted: hold, do not alert yet) | problem (negotiation failed: raise now) | clear (SA installed / child SA succeeded)."""
    vbs = varbinds(vbs_in)
    toid = trap_oid(vbs)
    if not toid or not _n(toid).startswith("1.3.6.1.4.1.25461.2.1.3.2."): return None
    if lookup(toid): return None          # catalogued PAN-OS traps (.1746/.1747, HA) keep their own rules
    get = lambda pre: next((str(v).strip() for o, v in vbs if (o == pre or o.startswith(pre + ".")) and isinstance(v, str) and str(v).strip()), "")
    ev = get(PAN_EVENT_ID).lower()
    if not ev: return None
    if ev in PAN_PENDING_EVENTS or ev.endswith("p2-delete"):
        action, what = "pending", "IPsec tunnel down"
    elif "nego" in ev and "fail" in ev:
        action, what = "problem", "IPsec negotiation failed"
    elif ev == "ipsec-key-install" or ("nego" in ev and ev.endswith("succ") and "child" in ev):
        action, what = "clear", "IPsec tunnel up"
    else:
        return None
    obj = get(PAN_OBJECT) or "any"
    spis = sorted({m.lower() for m in re.findall(r"SPI:\s*(?:0x)?([0-9A-Fa-f]+)", get(PAN_DESCR))})
    state = {"pending": "pending", "problem": "problem", "clear": "clear"}[action]
    return dict(family="ipsec", state=state, pan_action=action, kind=ALERT_KIND["ipsec"], severity="critical" if action != "clear" else "info",
                vendor="PAN-OS", name=ev, key="tun:" + _text(obj).lower(), detail=_text(obj), what=what, spis=spis, oid=_n(toid), mib="PAN-TRAPS")

def classify(vbs_in) -> dict | None:
    """vbs_in: varbinds as accepted by varbinds(). Returns None for an unknown OID (caller stores an info event), else
    {family, state, kind, severity, vendor, name, key, what, detail, oid, mib}."""
    vbs = varbinds(vbs_in)
    toid = trap_oid(vbs)
    if not toid: return None
    if _n(toid) in (UPS_ALARM_ADDED, UPS_ALARM_REMOVED) or _n(toid).startswith("1.3.6.1.2.1.33.2.0.") and _n(toid).rsplit(".", 1)[1] in ("3", "4"):
        added = _n(toid).endswith(("33.2.3", "33.2.0.3"))
        descr = next((str(v) for o, v in _find(vbs, UPS_ALARM_DESCR) + [x for x in vbs if x[0].startswith("1.3.6.1.2.1.33.1.6.2.1.3")]), "")
        alarm = UPS_ALARMS.get(_n(descr))
        if not alarm: return None
        key = "ups:" + _n(descr)
        return dict(family="power", state="problem" if added else "clear", kind=ALERT_KIND["power"], severity="critical" if added else "info", vendor="standard", name="upsTrapAlarmEntry" + ("Added" if added else "Removed"),
                    key=key, what=alarm + ("" if added else " (cleared)"), detail=alarm, oid=_n(toid), mib="UPS-MIB")
    rule = lookup(toid)
    if not rule: return None
    state = _status_state(rule, vbs)
    sev = rule.severity if state == rule.state else ("info" if state == "clear" else "critical")
    key = ""
    detail = ""
    if rule.key == "ifindex":
        idx, name = _ifindex(vbs); key = "if:" + (idx or "?"); detail = name or (f"interface {idx}" if idx else "an interface")
    elif rule.key == "tunnel":
        t = _tunnel_name(vbs); key = "tun:" + t.lower(); detail = t
    elif rule.key == "inst":
        i = _instance(vbs); key = "inst:" + (i or "device"); detail = ""
    return dict(family=rule.family, state=state, kind=ALERT_KIND[rule.family], severity=sev, vendor=rule.vendor, name=rule.name, key=key or rule.family,
                what=rule.what, detail=detail, oid=_n(toid), mib=rule.mib)

# ---------------------------------------------------------------- datagram header peek (no crypto, no state)
def peek(data: bytes) -> dict | None:
    """Read just enough of an SNMP datagram to gate it: {version: 0|1|3, user, engine_id, flags, community?}. None when it is not SNMP."""
    try:
        from pysnmp.proto import api
        ver = int(api.decodeMessageVersion(data))
    except Exception:
        return None
    if ver in (0, 1): return {"version": ver, "user": "", "engine_id": b"", "flags": 0}
    if ver != 3: return None
    try:
        from pyasn1.codec.ber import decoder
        from pysnmp.proto.mpmod.rfc3412 import SNMPv3Message
        from pysnmp.proto.secmod.rfc3414.service import UsmSecurityParameters
        msg, _ = decoder.decode(data, asn1Spec=SNMPv3Message())
        flags = bytes(msg["msgGlobalData"]["msgFlags"].asOctets() if hasattr(msg["msgGlobalData"]["msgFlags"], "asOctets") else msg["msgGlobalData"]["msgFlags"])
        sp, _ = decoder.decode(bytes(msg["msgSecurityParameters"].asOctets()), asn1Spec=UsmSecurityParameters())
        return {"version": 3, "user": bytes(sp["msgUserName"].asOctets()).decode("utf-8", "replace"), "engine_id": bytes(sp["msgAuthoritativeEngineId"].asOctets()),
                "flags": flags[0] if flags else 0}
    except Exception:
        return None

# ---------------------------------------------------------------- rate limiting
class Bucket:
    """Token bucket per key. allow(key) is False when the key spent its allowance; refills at rate_per_min/60 tokens a second."""
    def __init__(self, rate_per_min: float, burst: float | None = None, clock=time.monotonic, max_keys: int = 4096):
        self.rate = rate_per_min / 60.0; self.burst = float(burst if burst is not None else max(1.0, rate_per_min)); self.clock = clock; self.max_keys = max_keys
        self._s: dict[str, tuple[float, float]] = {}
    def allow(self, key: str) -> bool:
        t = self.clock(); tok, last = self._s.get(key, (self.burst, t))
        tok = min(self.burst, tok + (t - last) * self.rate)
        ok = tok >= 1.0
        if ok: tok -= 1.0
        if len(self._s) >= self.max_keys and key not in self._s:
            for k in sorted(self._s, key=lambda k: self._s[k][1])[: self.max_keys // 4]: self._s.pop(k, None)   # forget the least recently seen keys
        self._s[key] = (tok, t)
        return ok
