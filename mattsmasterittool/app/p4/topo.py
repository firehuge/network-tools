from ..certauto.acr.adapters._ssh_chan import exec_validated_ssh
import json
"""Topology map (0.29.0): links from every source MMIT already has, with a plain per-source summary.

Sources (each stored separately in topo_src keyed by (asset, source), so one never overwrites another):
  snmp        LLDP/CDP/ARP/bridge-MAC walk over SNMPv3 (opt-in per asset; v2c is never used)
  device-api  read-only operational calls through the asset's saved read connection: PAN-OS, FortiGate, F5 BIG-IP, Cisco FTD (never api_write)
  ssh         read-only show commands through the saved SSH login: Cisco IOS-XE, VyOS, MikroTik, pfSense (short timeouts)
  config      the latest stored configuration backup, parsed offline (interface addresses and static-route next hops; Panorama templates skipped)
  push        POST /api/topology/neighbors (controllers, scripts, host agents)
  DCIM cables, IPAM subnets (hub nodes) and IPsec tunnels (managed <-> managed, or managed <-> external partner) are read from their own tables.
Links: lldp / cdp / mndp (neighbor tables), mac (host on an access port), arp, l3-subnet (two assets on one /30 or /31), route (next hop is another
asset's address), subnet (asset on a LAN hub), cable (DCIM), ipsec. Collection is never automatic unless 'topo_enabled' is turned on."""
import os, json, asyncio, secrets, ipaddress, datetime as dt
from fastapi import APIRouter, Request, Form, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse, Response
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from . import topoparse as P
from . import topoexport as X

SCHEMA = """
CREATE TABLE IF NOT EXISTS topo_raw(asset_id INTEGER PRIMARY KEY, ts TEXT, source TEXT, data TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS topo_src(asset_id INTEGER, source TEXT, ts TEXT, data TEXT, error TEXT, PRIMARY KEY(asset_id, source));
CREATE TABLE IF NOT EXISTS topo_links(id INTEGER PRIMARY KEY, a_asset INTEGER, a_port TEXT, b_asset INTEGER, b_name TEXT, b_port TEXT, proto TEXT, seen TEXT);
"""
router = APIRouter()
ROLES = ("Network", "Server", "ISSO")
PARSER_VERSION = 1
LABEL = {"snmp": "SNMPv3", "fixture": "SNMPv3 (fixture)", "push": "Neighbor API", "device-api": "Device API", "ssh": "SSH", "config": "Config backup"}
SOURCES = ("snmp", "api", "ssh", "config", "ipam", "dcim", "ipsec")   # what the Collection-sources panel can switch on and off
SRC_LABEL = {"snmp": "SNMPv3", "api": "Device API", "ssh": "SSH", "config": "Config backups", "ipam": "IPAM subnets", "dcim": "DCIM cables", "ipsec": "IPsec tunnels"}
SRC_OF = {"snmp": "snmp", "fixture": "snmp", "device-api": "api", "ssh": "ssh", "config": "config"}   # stored source -> toggle (the neighbor API push is always used)


def enabled_sources():
    """Sources switched on in the topology page (setting topo_sources, comma list); all of them until someone changes it."""
    got = [x for x in (setting("topo_sources") or "").split(",") if x in SOURCES]
    return set(got) if got else set(SOURCES)


API_VENDORS = ("paloalto", "fortinet", "f5", "ftd")
SSH_VENDORS = ("cisco", "juniper", "mikrotik", "pfsense", "vyos")
PROTOS = ("lldp", "cdp", "mndp")
STRONG = ("lldp", "cdp", "mndp", "cable", "l3-subnet", "ipsec")   # a direct adjacency: weaker evidence between the same two assets is not drawn again


def migrate():
    """topo_links gains src/info/b_kind; the one-row-per-asset topo_raw moves into topo_src (idempotent)."""
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(topo_links)")]
        for col in ("src", "info", "b_kind"):
            if col not in cols: c.execute(f"ALTER TABLE topo_links ADD COLUMN {col} TEXT")
        c.execute("""INSERT OR IGNORE INTO topo_src(asset_id,source,ts,data,error)
                     SELECT asset_id, CASE source WHEN 'api' THEN 'push' WHEN 'fixture' THEN 'fixture' ELSE 'snmp' END, ts, data, error FROM topo_raw""")
        c.execute("DELETE FROM topo_raw")


O = {"lldp_name": "1.0.8802.1.1.2.1.4.1.1.9", "lldp_rport": "1.0.8802.1.1.2.1.4.1.1.7", "lldp_rdesc": "1.0.8802.1.1.2.1.4.1.1.8", "lldp_lport": "1.0.8802.1.1.2.1.3.7.1.3",
     "cdp_dev": "1.3.6.1.4.1.9.9.23.1.2.1.1.6", "cdp_port": "1.3.6.1.4.1.9.9.23.1.2.1.1.7", "if_name": "1.3.6.1.2.1.31.1.1.1.1",
     "arp": "1.3.6.1.2.1.4.22.1.2", "fdb_port": "1.3.6.1.2.1.17.4.3.1.2", "bport_if": "1.3.6.1.2.1.17.1.4.1.2"}

def _mac(v):
    if isinstance(v, (bytes, bytearray)): return ":".join(f"{b:02x}" for b in v)
    s = str(v).lower().replace("0x", "").replace("-", "").replace(":", "").replace(".", "")
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else str(v).lower()
def _str(v):
    try:
        b = v.asOctets(); s = b.decode("utf-8")
        return s if s.isprintable() else _mac(b)
    except Exception: return str(v)

async def _walk(ip, cfg, oid, port=161, timeout=3):
    from pysnmp.hlapi.v3arch.asyncio import walk_cmd, SnmpEngine, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
    from ..agents import snmp_auth_obj
    out = {}; eng = SnmpEngine(); tgt = await UdpTransportTarget.create((ip, port), timeout=timeout, retries=1)
    async for e, s, _, binds in walk_cmd(eng, snmp_auth_obj(cfg), tgt, ContextData(), ObjectType(ObjectIdentity(oid)), lexicographicMode=False):
        if e: raise TimeoutError(str(e))   # unreachable / auth failure: abort the whole device fast
        if s: break
        for n, v in binds: out[str(n)[len(oid) + 1:]] = v
        if len(out) > 20000: break
    return out

async def snmp_collect(ip, cfg, port=161):
    w = {k: await _walk(ip, cfg, o, port) for k, o in O.items()}
    ifn = {k: _str(v) for k, v in w["if_name"].items()}
    lport = {k: _str(v) for k, v in w["lldp_lport"].items()}
    lldp = []
    for k, v in w["lldp_name"].items():   # index: timeMark.localPortNum.remIndex
        p = k.split("."); lp = p[1] if len(p) > 2 else ""
        lldp.append({"local_port": lport.get(lp) or ifn.get(lp) or lp, "remote_name": _str(v), "remote_port": _str(w["lldp_rport"].get(k, "")) or _str(w["lldp_rdesc"].get(k, ""))})
    cdp = [{"local_port": ifn.get(k.split(".")[0], k.split(".")[0]), "remote_name": _str(v), "remote_port": _str(w["cdp_port"].get(k, ""))} for k, v in w["cdp_dev"].items()]
    arp = [{"ip": ".".join(k.split(".")[1:5]), "mac": _mac(v.asOctets() if hasattr(v, "asOctets") else v), "port": ifn.get(k.split(".")[0], "")} for k, v in w["arp"].items()]
    bif = {k: str(v) for k, v in w["bport_if"].items()}
    mac = [{"mac": ":".join(f"{int(x):02x}" for x in k.split(".")), "port": ifn.get(bif.get(str(v), ""), str(v))} for k, v in w["fdb_port"].items() if len(k.split(".")) == 6]
    return {"lldp": lldp, "cdp": cdp, "arp": arp, "mac": mac}

def _cfg(a):
    from .. import snmpv3
    cfg = snmpv3.asset_cfg(a)
    if not cfg:
        raise RuntimeError("SNMPv3 is required for topology collection; v2c communities are not used")
    return cfg


# ---------------------------------------------------------------- storage
def put(aid, source, data=None, error=None):
    ex("""INSERT INTO topo_src(asset_id,source,ts,data,error) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,source) DO UPDATE SET ts=excluded.ts,
          data=COALESCE(excluded.data, topo_src.data), error=excluded.error""", (aid, source, now(), json.dumps(data) if data is not None else None, error))

def store(aid, data, src, relink=True):
    put(aid, src, data)
    if relink: rebuild()


def collect(a):
    """SNMPv3 walk of one asset (opt-in credentials). -> (data, error)"""
    fx = os.environ.get("ITOPS_TOPO_FIXTURE_DIR")   # lab/test hook: {dir}/{asset name}.json in the same shape as the neighbor API
    src = "snmp"
    try:
        if fx and os.path.exists(os.path.join(fx, f"{a['name']}.json")): data, src = json.load(open(os.path.join(fx, f"{a['name']}.json"))), "fixture"
        else:
            host, _, port = (a["ip"] or "").partition(":")
            data = asyncio.run(snmp_collect(host, _cfg(a), int(port or 161)))
        store(a["id"], data, src, relink=False); return data, None
    except Exception as e:
        put(a["id"], "snmp", None, f"{type(e).__name__}: {e}"[:300]); return None, str(e)


def _targets():
    fx = os.environ.get("ITOPS_TOPO_FIXTURE_DIR"); names = [f[:-5].lower() for f in os.listdir(fx) if f.endswith(".json")] if fx and os.path.isdir(fx) else []
    return q("""SELECT * FROM assets WHERE ((snmp_v3 IS NOT NULL AND snmp_v3!='') OR snmp_cred_id IS NOT NULL) AND COALESCE(demo,0)=0
                 OR lower(name) IN (SELECT value FROM json_each(?))""", (json.dumps(list(names)),))


# ---------------------------------------------------------------- device API / SSH (read-only)
def plan(a, creds=True):
    """The read connection topology may use for this asset. -> (method, vendor, conn) or (None, reason, None).
    Only the saved read-only API/SSH connection is considered (never api_write); the CMDB-host and tenant guards of Config backup apply."""
    from . import fwretrieve, netcfg
    ip = (a.get("ip") or "").partition(":")[0].strip()
    if a.get("demo"): return None, "demo asset", None
    if not ip: return None, "no management IP", None
    cands = [c for c in fwretrieve.candidates(a) if c.get("method") in ("api", "ssh")]
    if not cands: return None, "no saved read-only connection", None
    vendor = next((c["vendor"] for c in cands if c["vendor"] in API_VENDORS + SSH_VENDORS), None)
    if not vendor: return None, "vendor not supported for topology", None
    if vendor == "paloalto" and P.is_panorama(a): return None, "Panorama (managed firewalls are read directly)", None
    want = "api" if vendor in API_VENDORS else "ssh"
    c = next((c for c in cands if c["method"] == want and c["vendor"] == vendor), None)
    if not c: return None, f"no saved {want.upper()} connection", None
    bad = (fwretrieve.check(a, c) if vendor in fwretrieve.SUPPORTED else fwretrieve.authorize(a, c))[0]   # Junos: status and neighbor tables only, no rule retrieval
    if bad: return None, f"connection not authorized ({bad})", None
    if not creds: return want, vendor, None
    cr = netcfg._creds({**c, "asset_id": a["id"]}) or {}
    ok = bool(cr.get("api_key")) if (want == "api" and vendor in ("paloalto", "fortinet")) else bool(cr.get("username") and cr.get("password"))
    if not ok: return None, "saved connection has no usable credential", None
    return want, vendor, {"host": ip, "port": c.get("port") or cr.get("port"), "verify": bool(c.get("verify_tls")), "cr": cr}


def _api_panos(cn):
    import httpx
    base = f"https://{cn['host']}:{cn['port'] or 443}"; d, notes = {}, []
    with httpx.Client(verify=cn["verify"], timeout=12, headers={"X-PAN-KEY": cn["cr"]["api_key"]}) as c:
        for k, cmd in P.PAN_OPS.items():
            try:
                r = c.get(f"{base}/api/", params={"type": "op", "cmd": cmd}); r.raise_for_status()
                if 'status="error"' in r.text[:400]: raise RuntimeError("device refused the command")
                d[k] = P.parse_panos(k, r.text)
            except Exception as e: notes.append(f"{k}: {type(e).__name__}"); d[k] = []
    return d, notes


def _api_fortigate(cn):
    import httpx
    base = f"https://{cn['host']}:{cn['port'] or 443}"; d, notes = {}, []
    with httpx.Client(verify=cn["verify"], timeout=12, headers={"Authorization": f"Bearer {cn['cr']['api_key']}"}) as c:
        for k, path in P.FGT_PATHS.items():
            try:
                r = c.get(base + path); r.raise_for_status(); d[k] = P.parse_fortigate(k, r.json())
            except Exception as e: notes.append(f"{k}: {type(e).__name__}"); d[k] = []
    return d, notes


def _api_f5(cn):
    import httpx
    base = f"https://{cn['host']}:{cn['port'] or 443}"; d, notes = {}, []
    with httpx.Client(verify=cn["verify"], timeout=12, auth=(cn["cr"]["username"], cn["cr"]["password"])) as c:
        for k, path in P.F5_PATHS.items():
            try:
                r = c.get(base + path); r.raise_for_status(); d[k] = P.parse_f5(k, r.json())
            except Exception as e: notes.append(f"{k}: {type(e).__name__}"); d[k] = []
    return d, notes


def _api_ftd(cn):
    from . import ftd
    d, notes = {"ifaces": [], "routes": []}, []
    with ftd.session(cn["host"], cn["port"], cn["cr"]["username"], cn["cr"]["password"], cn["verify"]) as get:
        try: d["ifaces"] = P.parse_ftd_ifaces(get("/devices/default/interfaces", limit=1000))
        except Exception as e: notes.append(f"interfaces: {type(e).__name__}")
        try:
            objs = {o.get("name"): o.get("value") for o in ((get("/object/networks", limit=1000) or {}).get("items") or []) if o.get("value")}
            for vr in ((get("/devices/default/routing/virtualrouters") or {}).get("items") or [])[:2]:
                d["routes"] += P.parse_ftd_routes(get(f"/devices/default/routing/virtualrouters/{vr['id']}/staticrouteentries", limit=1000), objs)
        except Exception as e: notes.append(f"routes: {type(e).__name__}")
    return d, notes


API_COLLECTORS = {"paloalto": _api_panos, "fortinet": _api_fortigate, "f5": _api_f5, "ftd": _api_ftd}
SSH_SETS = {"cisco": (P.IOS_CMDS, P.parse_iosxe), "juniper": (P.JUNOS_CMDS, P.parse_junos), "mikrotik": (P.ROS_CMDS, P.parse_ros), "pfsense": (P.PFS_CMDS, P.parse_pfsense), "vyos": (P.VYOS_CMDS, P.parse_vyos)}


def ssh_run(cn, cmds, timeout=10):
    """One read-only exec channel per command, short timeouts; a failing command does not stop the rest. -> ({cmd: text}, [notes])"""
    import paramiko
    from ..db import DATA_DIR
    cl = paramiko.SSHClient(); from .. import sshpin; sshpin.apply(cl, cn["host"], cn["port"] or 22)
    cl.connect(cn["host"], port=cn["port"] or 22, username=cn["cr"]["username"], password=cn["cr"]["password"], timeout=8, banner_timeout=10,
               auth_timeout=10, allow_agent=False, look_for_keys=False)
    out, notes = {}, []
    try:
        for c in cmds:
            try:
                _, o, e = exec_validated_ssh(cl, c, timeout=timeout)
                out[c] = (o.read() + e.read()).decode(errors="replace").replace("\r\n", "\n")
            except Exception as ex_: out[c] = ""; notes.append(f"{c.split()[-1] if ' ' in c else c}: {type(ex_).__name__}")
    finally: cl.close()
    if notes or not any(out.values()):   # some devices (IOS-XE) drop exec channels: retry once as one read-only interactive session
        try:
            o2, n2 = _ssh_interactive(cn, cmds)
            if any(o2.values()): out, notes = o2, n2
        except Exception as ex_: notes.append(f"interactive: {type(ex_).__name__}")
    return out, notes


def _ssh_interactive(cn, cmds):
    """Fallback: one interactive session sending the same read-only show commands, then split by the echoed command lines."""
    import re
    from .. import scanner
    txt = scanner._ssh_shell(cn["host"], cn["port"] or 22, cn["cr"]["username"], cn["cr"]["password"], "terminal length 0\n" + "\n".join(cmds) + "\n").replace("\r\n", "\n").replace("\r", "\n")
    pos, at, notes = [], 0, []
    for c in cmds:
        m = re.compile(re.escape(c) + r"[ \t]*\n").search(txt, at)
        if not m: pos.append(None); notes.append(f"{c.split()[-1]}: no output"); continue
        pos.append((m.start(), m.end())); at = m.end()
    out = {}
    for i, c in enumerate(cmds):
        if not pos[i]: out[c] = ""; continue
        nxt = next((p for p in pos[i + 1:] if p), None)
        end = txt.rfind("\n", pos[i][1], nxt[0]) if nxt else len(txt)   # cut back to the start of the next prompt line
        out[c] = txt[pos[i][1]:end if end > pos[i][1] else (nxt[0] if nxt else len(txt))]
    return out, notes


def collect_device(a, pl):
    """Read-only live collection through the saved connection. -> (source, data, error)"""
    method, vendor, cn = pl
    src = "device-api" if method == "api" else "ssh"
    fx = os.environ.get("ITOPS_TOPO_DEVICE_FIXTURE_DIR")   # lab/test hook: {dir}/{asset name}.{api|ssh}.json (neutral shape) instead of touching a device
    try:
        if fx and os.path.exists(os.path.join(fx, f"{a['name']}.{method}.json")): d, notes = json.load(open(os.path.join(fx, f"{a['name']}.{method}.json"))), []
        elif method == "api": d, notes = API_COLLECTORS[vendor](cn)
        else:
            cmds, parse = SSH_SETS[vendor]; outs, notes = ssh_run(cn, cmds); d = parse(outs)
            if not any(outs.values()): raise RuntimeError("no output from the device")
        if not any(d.get(k) for k in ("lldp", "cdp", "mndp", "arp", "ifaces", "routes")) and notes: raise RuntimeError("; ".join(notes))
        d["notes"] = notes
        put(a["id"], src, d); return src, d, None
    except Exception as e:
        err = f"{type(e).__name__}: {e}"[:300]; put(a["id"], src, None, err); return src, None, err


# ---------------------------------------------------------------- stored configuration backups
def collect_config(a):
    """Parse the latest stored configuration (offline; no device contact). -> 'parsed' | 'unchanged' | 'skipped:<why>'"""
    v = q("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (a["id"],), one=True)
    if not v: return "skipped:no stored configuration"
    old = q("SELECT data FROM topo_src WHERE asset_id=? AND source='config'", (a["id"],), one=True)
    if old and old.get("data"):
        try:
            o = json.loads(old["data"])
            if o.get("ver") == v["id"] and o.get("pv") == PARSER_VERSION: return "unchanged"
        except Exception: pass
    if P.is_panorama(a):   # device-group/template objects belong to the managed firewalls (collected from them), not to Panorama
        put(a["id"], "config", {"ver": v["id"], "pv": PARSER_VERSION, "ifaces": [], "routes": [], "note": "Panorama templates skipped"}); return "skipped:Panorama templates"
    from . import netcfg
    t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    vendor = (t or {}).get("vendor") or netcfg.guess_vendor(a)
    body = (q("SELECT body FROM cfg_versions WHERE id=?", (v["id"],), one=True) or {}).get("body") or ""
    if vendor not in P.CONFIG_PARSERS: vendor = P.sniff_vendor(body)
    if vendor not in P.CONFIG_PARSERS: return "skipped:no parser for this vendor"
    try: d = P.CONFIG_PARSERS[vendor](body)
    except Exception as e: put(a["id"], "config", None, f"{type(e).__name__}: {e}"[:200]); return f"skipped:{type(e).__name__}"
    d.update({"ver": v["id"], "pv": PARSER_VERSION}); put(a["id"], "config", d); return "parsed"


# ---------------------------------------------------------------- link inference (pure)
import re as _re
_ABBR = [("tengigabitethernet", "te"), ("twentyfivegige", "twe"), ("fortygigabitethernet", "fo"), ("hundredgige", "hu"), ("gigabitethernet", "gi"), ("fastethernet", "fa"), ("ethernet", "eth")]
def _port(p):
    p = (p or "").strip().lower().replace(" ", "")
    for a, b in _ABBR:
        if p.startswith(a): return b + p[len(a):]
    return p
def _short(n): return (n or "").split(".")[0].split("(")[0].strip().lower()

def _merge(srcs):
    """[(source, data)] -> one dict of lists, each entry tagged with its source label ('_s'), de-duplicated."""
    out = {}
    for src, d in srcs:
        for k in ("lldp", "cdp", "mndp", "arp", "mac", "ifaces", "routes"):
            for e in (d or {}).get(k) or []:
                if not isinstance(e, dict): continue
                key = json.dumps({x: y for x, y in e.items() if x != "_s"}, sort_keys=True)
                cur = out.setdefault(k, {})
                if key in cur:
                    if LABEL.get(src, src) not in cur[key]["_s"].split("+"): cur[key]["_s"] += "+" + LABEL.get(src, src)
                else: cur[key] = {**e, "_s": LABEL.get(src, src)}
    return {k: list(v.values()) for k, v in out.items()}


def _usrc(*labels):
    """'Device API+Config backup' style label: each source once, in a fixed order."""
    seen = {x for l in labels for x in (l or "").split("+") if x}
    order = list(LABEL.values()) + ["CMDB"]
    return "+".join(sorted(seen, key=lambda x: order.index(x) if x in order else 99))


def derive(assets, srcs, subnets=(), tunnels=(), cables=(), maxmac=3, hostnames=None):
    """Pure link inference. assets [{id,name,ip,site,type}], srcs {asset_id: [(source, data)]}, subnets [{cidr,...}] (real IPAM only), tunnels [ipsec rows],
    cables [(a, a_port, b, b_name, b_port, hops)]. -> list of dicts {a,ap,b,bn,bp,proto,src,info,kind}."""
    A = {a["id"]: a for a in assets}
    # Panorama's stored configuration holds template/device-group objects of the firewalls it manages: never a source of its own links
    data = {aid: _merge([(src, d) for src, d in s if not (src == "config" and P.is_panorama(A[aid]))]) for aid, s in srcs.items() if aid in A}
    by_name = {_short(a["name"]): a["id"] for a in assets}
    for aid, h in (hostnames or {}).items():
        if aid in A: by_name.setdefault(_short(h), aid)
    cmdb = {}
    for a in assets:
        ip = (a.get("ip") or "").partition(":")[0].strip()
        if ip: cmdb.setdefault(ip, a["id"])
    owners = {}
    for aid, d in data.items():
        for i in d.get("ifaces", []): owners.setdefault(i["ip"], {}).setdefault(aid, i.get("name") or "")
    def owner(ip):
        ids = set(owners.get(ip, {})) | ({cmdb[ip]} if ip in cmdb else set())
        if len(ids) == 1: return next(iter(ids))
        return cmdb.get(ip)
    def ifn(aid, ip): return owners.get(ip, {}).get(aid) or ""
    nm = lambda aid: A[aid]["name"]
    links, pairs, seen = [], set(), set()
    def add(a, ap, b, bn, bp, proto, src, info="", kind=None):
        links.append({"a": a, "ap": ap, "b": b, "bn": bn, "bp": bp, "proto": proto, "src": src, "info": info, "kind": kind})
        if b and proto in STRONG: pairs.add(frozenset((a, b)))
    def linked(x, y): return frozenset((x, y)) in pairs
    # 1. neighbor tables
    for aid, d in data.items():
        for proto in PROTOS:
            for n in d.get(proto, []):
                b = by_name.get(_short(n.get("remote_name"))) or (owner(n["remote_ip"]) if n.get("remote_ip") else None)
                if b == aid: continue
                key = tuple(sorted([(aid, _port(n.get("local_port"))), (b or _short(n.get("remote_name")), _port(n.get("remote_port")))], key=str))
                if key in seen: continue
                seen.add(key); add(aid, n.get("local_port"), b, n.get("remote_name"), n.get("remote_port"), proto, n.get("_s", ""),
                                   f"{proto.upper()} neighbor {n.get('remote_name')} {n.get('remote_port') or ''}".strip())
    # 2. L3 segments: /30 and /31 shared by exactly two assets are a direct link; wider shared networks (and real IPAM subnets) are LAN hubs
    ipam = {}
    for s in subnets:
        try: ipam[ipaddress.ip_network(s["cidr"], strict=False)] = s
        except (ValueError, KeyError, TypeError): pass
    mem = {}
    for aid, d in data.items():
        for i in d.get("ifaces", []):
            p = i.get("prefix")
            if p is None or p < 8 or p > 31: continue
            try: net = ipaddress.ip_network(f"{i['ip']}/{p}", strict=False)
            except ValueError: continue
            if net.is_loopback or net.is_link_local: continue
            mem.setdefault(net, {}).setdefault(aid, (i.get("name") or "", i["ip"], i.get("_s", "")))
    for net in ipam: mem.setdefault(net, {})
    for ip, aid in cmdb.items():
        ipo = ipaddress.ip_address(ip)
        for net, m in mem.items():
            if (net.prefixlen <= 29 or net in ipam) and ipo in net: m.setdefault(aid, ("", ip, "CMDB"))
    for net, m in sorted(mem.items(), key=lambda kv: (int(kv[0].network_address), kv[0].prefixlen)):
        if net.prefixlen >= 30 and net not in ipam and len(m) == 2:
            (x, (xp, xip, xs)), (y, (yp, yip, ys)) = sorted(m.items())
            add(x, xp, y, nm(y), yp, "l3-subnet", _usrc(xs, ys), f"{net}: {nm(x)} {xp} {xip} <-> {nm(y)} {yp} {yip}")
        elif (net in ipam and len(m) >= 1) or len(m) >= 2:
            s = ipam.get(net)
            for aid, (pn, pip, ps) in sorted(m.items()):
                add(aid, pn, None, str(net), "", "subnet", ps if ps == "CMDB" else ps, f"{pip} on {net}" + (f" ({s.get('vlan_name') or s.get('description') or 'IPAM'})" if s else " (inferred from interface addresses)"), "subnet")
    # 3. static-route next hops that are another asset's address
    for aid, d in data.items():
        for r in d.get("routes", []):
            b = owner(r["gw"])
            if not b or b == aid or linked(aid, b) or aid in owners.get(r["gw"], {}): continue
            add(aid, r.get("iface") or "", b, nm(b), ifn(b, r["gw"]), "route", r.get("_s", ""), f"route {r.get('dst')} via {r['gw']} ({nm(b)} {ifn(b, r['gw'])})".strip())
            pairs.add(frozenset((aid, b)))
    # 4. host -> access port (ARP + bridge MAC tables) and ARP-only sightings
    ip2mac = {}
    for d in data.values():
        for r in d.get("arp", []): ip2mac.setdefault(r["ip"], r["mac"].lower())
    for aid, d in data.items():
        up = {n.get("local_port") for p in PROTOS for n in d.get(p, [])}; cnt = {}
        for m in d.get("mac", []): cnt[m["port"]] = cnt.get(m["port"], 0) + 1
        mac2port = {m["mac"].lower(): m["port"] for m in d.get("mac", []) if m["port"] not in up and cnt[m["port"]] <= maxmac}
        for a in assets:
            if a["id"] == aid or a["id"] in data and any(l["a"] == a["id"] or l["b"] == a["id"] for l in links): continue
            mac = ip2mac.get((a["ip"] or "").partition(":")[0])
            if mac and mac in mac2port: add(aid, mac2port[mac], a["id"], a["name"], mac, "mac", "", f"host {a['name']} ({mac}) on access port {mac2port[mac]}")
    hub_of = {}
    for l in links:
        if l["proto"] == "subnet": hub_of.setdefault(l["a"], set()).add(l["bn"])
    for aid, d in data.items():
        for r in d.get("arp", []):
            b = owner(r["ip"])
            if not b or b == aid or r["ip"] in owners and aid in owners[r["ip"]]: continue
            if linked(aid, b) or hub_of.get(aid, set()) & hub_of.get(b, set()) or any(l["proto"] in ("mac", "arp") and {l["a"], l["b"]} == {aid, b} for l in links): continue
            add(aid, r.get("port") or "", b, nm(b), r["mac"], "arp", r.get("_s", ""), f"ARP: {r['ip']} ({r['mac']}) seen on {r.get('port') or '?'}")
    # 5. DCIM cabling and IPsec tunnels
    for a, ap, b, bn, bp, hops in cables:
        if not any({l["a"], l["b"]} == {a, b} and l["proto"] != "mac" for l in links): add(a, ap, b, bn, bp, "cable", "DCIM", f"cable via {hops} hop(s)")
    done = set()
    for t in tunnels:
        a = t.get("asset_id")
        if a not in A or t.get("status") in ("Draft", "Disabled", "Decommissioned"): continue
        peer = t.get("b_asset_id") if t.get("mode") == "managed" and t.get("b_asset_id") in A else (owner(t["peer_ip"]) if t.get("peer_ip") else None)
        det = f"IPsec {t.get('name')} · {t.get('status')} · {t.get('ike_version') or ''} · {t.get('local_ts') or '?'} <-> {t.get('remote_ts') or '?'}".replace("  ", " ")
        if peer and peer != a:
            key = (frozenset((a, peer)), frozenset((t.get("local_ip") or "", t.get("peer_ip") or "")))
            if key in done: continue
            done.add(key); add(a, t.get("local_ip") or "", peer, nm(peer), t.get("peer_ip") or "", "ipsec", "IPsec tunnels", det)
        else:
            label = t.get("customer_name") or t.get("peer_id") or t.get("peer_ip") or t.get("name") or "partner"
            add(a, t.get("local_ip") or "", None, label, t.get("peer_ip") or "", "ipsec", "IPsec tunnels", det + " · external partner side", "ipsec-peer")
    return links


# ---------------------------------------------------------------- rebuild / graph
def _collected():
    out = {}
    for r in q("SELECT asset_id, source, data FROM topo_src WHERE data IS NOT NULL"):
        try: out.setdefault(r["asset_id"], []).append((r["source"], json.loads(r["data"])))
        except ValueError: pass
    return out


def rebuild(enabled=None):
    """Recompute all links from the latest stored data of every source that is switched on (idempotent)."""
    en = set(enabled) if enabled is not None else enabled_sources()
    raws = {aid: [(s_, d_) for s_, d_ in lst if SRC_OF.get(s_) is None or SRC_OF[s_] in en] for aid, lst in _collected().items()}
    assets = q("SELECT id, name, ip, site, type, model FROM assets WHERE COALESCE(demo,0)=0 OR id IN (SELECT asset_id FROM topo_src WHERE source IN ('snmp','fixture','push'))")
    subnets = q("SELECT * FROM subnets WHERE COALESCE(demo,0)=0") if "ipam" in en else []
    try: tunnels = q("SELECT * FROM ipsec_tunnels WHERE asset_id IS NOT NULL") if "ipsec" in en else []
    except Exception: tunnels = []
    try:   # physical cabling from DCIM (traced end-to-end through patch panels)
        from . import dcim
        cables = dcim.asset_links() if "dcim" in en else []
    except Exception: cables = []
    try: hostnames = {r["asset_id"]: r["hostname"] for r in q("SELECT asset_id, hostname FROM agents WHERE COALESCE(revoked,0)=0 AND hostname IS NOT NULL")}
    except Exception: hostnames = {}
    links = derive(assets, raws, subnets, tunnels, cables, int(setting("topo_access_max_macs") or 3), hostnames)
    ex("DELETE FROM topo_links")
    for l in links: ex("INSERT INTO topo_links(a_asset,a_port,b_asset,b_name,b_port,proto,seen,src,info,b_kind) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (l["a"], l["ap"], l["b"], l["bn"], l["bp"], l["proto"], now(), l["src"], l["info"], l["kind"]))
    return len(links)


def graph(site=""):
    links = q("SELECT * FROM topo_links"); ids = {l["a_asset"] for l in links} | {l["b_asset"] for l in links if l["b_asset"]}
    nodes = {a["id"]: {"id": a["id"], "name": a["name"], "type": a["type"] or "", "site": a["site"] or "", "ip": a["ip"] or "", "status": a["status"] or "unknown"}
             for a in q("SELECT id,name,type,site,ip,status FROM assets WHERE id IN (SELECT value FROM json_each(?))", (json.dumps(list(ids)),))}
    ipam = {}
    for s in q("SELECT cidr, site, vlan_name, description FROM subnets WHERE COALESCE(demo,0)=0"):
        try: ipam[str(ipaddress.ip_network(s["cidr"], strict=False))] = s
        except ValueError: pass
    edges = []
    for l in links:
        b = l["b_asset"]
        if not b:
            kind = l.get("b_kind") or "unmanaged"; b = {"subnet": "s:", "ipsec-peer": "p:"}.get(kind, "x:") + str(l["b_name"])
            if kind == "subnet":
                s = ipam.get(l["b_name"], {})
                nodes.setdefault(b, {"id": b, "name": l["b_name"], "type": "subnet", "site": s.get("site") or "", "ip": s.get("vlan_name") or s.get("description") or "", "status": "external"})
            else: nodes.setdefault(b, {"id": b, "name": l["b_name"], "type": "ipsec-peer" if kind == "ipsec-peer" else "unmanaged", "site": "", "ip": l["b_port"] if kind == "ipsec-peer" else "", "status": "external"})
        edges.append({"s": l["a_asset"], "t": b, "sp": l["a_port"], "tp": l["b_port"], "proto": l["proto"], "src": l.get("src") or "", "info": l.get("info") or ""})
    if site:
        keep = {k for k, n in nodes.items() if n["site"] == site}; edges = [e for e in edges if e["s"] in keep or e["t"] in keep]
        keep |= {e["s"] for e in edges} | {e["t"] for e in edges}; nodes = {k: v for k, v in nodes.items() if k in keep}
    return {"nodes": list(nodes.values()), "edges": edges}


# ---------------------------------------------------------------- orchestration
def eligibility():
    """What each source can use right now (the page header)."""
    assets = q("SELECT * FROM assets WHERE COALESCE(demo,0)=0 AND ip IS NOT NULL AND ip!=''")
    api = ssh = 0
    for a in assets:
        try: m = plan(a, creds=False)[0]
        except Exception: m = None
        api += m == "api"; ssh += m == "ssh"
    cfg = len(q("SELECT DISTINCT asset_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE COALESCE(demo,0)=0)"))
    cnt = lambda sql: (q(sql, one=True) or {}).get("n", 0)
    try: ipsec = cnt("SELECT COUNT(*) n FROM ipsec_tunnels WHERE asset_id IS NOT NULL AND status NOT IN ('Draft','Disabled','Decommissioned')")
    except Exception: ipsec = 0
    return {"snmp": len(_targets()), "api": api, "ssh": ssh, "config": cfg, "ipam": cnt("SELECT COUNT(*) n FROM subnets WHERE COALESCE(demo,0)=0"),
            "dcim": cnt("SELECT COUNT(*) n FROM dcim_cables"), "ipsec": ipsec, "push": cnt("SELECT COUNT(*) n FROM topo_src WHERE source='push'")}


def collect_all(only=None, enabled=None):
    """Run every source that is switched on once (read-only) and rebuild the links. only = one asset id; enabled = source keys (default: the saved
    Collection-sources setting). -> summary dict for P.format_banner"""
    en = set(enabled) if enabled is not None else enabled_sources()
    from concurrent.futures import ThreadPoolExecutor
    one = (lambda rows: [r for r in rows if only is None or r["id"] == only])
    snmp = one(_targets()) if "snmp" in en else []
    assets = one(q("SELECT * FROM assets WHERE COALESCE(demo,0)=0 AND ip IS NOT NULL AND ip!=''"))
    plans, skipped_why = {}, []
    for a in assets:
        try: pl = plan(a)
        except Exception as e: pl = (None, f"{type(e).__name__}", None)
        if pl[0] and pl[0] in en: plans[a["id"]] = (a, pl)   # pl[0] is "api" or "ssh"
    s = {"snmp": {"eligible": len(snmp), "ok": 0, "failed": 0, "why": "no asset has SNMPv3 credentials"}, "api": {"eligible": 0, "ok": 0, "failed": 0, "why": "no saved read-only API connection"},
         "ssh": {"eligible": 0, "ok": 0, "failed": 0, "why": "no saved SSH login"}, "config": {"parsed": 0, "skipped": 0}, "errors": []}
    for a, pl in plans.values(): s["api" if pl[0] == "api" else "ssh"]["eligible"] += 1
    with ThreadPoolExecutor(8) as pool:
        f1 = [(a, pool.submit(collect, a)) for a in snmp]
        f2 = [(a, pool.submit(collect_device, a, pl)) for a, pl in plans.values()]
        for a, f in f1:
            _, e = f.result(); s["snmp"]["failed" if e else "ok"] += 1
            if e: s["errors"].append(f"{a['name']} SNMPv3: {e[:80]}")
        for a, f in f2:
            src, _, e = f.result(); k = "api" if src == "device-api" else "ssh"; s[k]["failed" if e else "ok"] += 1
            if e: s["errors"].append(f"{a['name']} {LABEL[src]}: {e[:80]}")
    for a in (one(q("SELECT * FROM assets WHERE COALESCE(demo,0)=0")) if "config" in en else []):
        try: r = collect_config(a)
        except Exception as e: r = f"skipped:{type(e).__name__}"
        if r.startswith("skipped"):
            if "no stored configuration" not in r: s["config"]["skipped"] += 1
        else: s["config"]["parsed"] += 1
    e = eligibility(); s["ipam"], s["dcim"], s["ipsec"] = (e[k] if k in en else 0 for k in ("ipam", "dcim", "ipsec"))
    s["off"] = [k for k in SOURCES if k not in en]
    s["links"] = rebuild(en)
    return s


def collect_many(assets):
    """SNMP walks of the given assets only (kept for the neighbor tooling and tests); rebuilds once."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(8) as pool: res = list(pool.map(collect, [a for a in assets if a]))
    rebuild(); return res


import threading as _th
_BUSY = _th.Lock()
def tick():
    if setting("topo_enabled") != "1": return   # topology collection is opt-in (Settings), never automatic, never at startup
    iv = int(setting("topo_interval_min") or 360); last = setting("topo_last_run") or ""
    if last > (dt.datetime.now() - dt.timedelta(minutes=iv)).isoformat(sep=" "): return
    setset("topo_last_run", now())
    def run():
        if not _BUSY.acquire(False): return
        try: collect_all()
        finally: _BUSY.release()
    _th.Thread(target=run, daemon=True).start()   # walks and device reads can take minutes: never block the shared P4 tick loop


# ---------------------------------------------------------------- routes
@router.get("/topology", response_class=HTMLResponse)
def topo_page(request: Request, site: str = "", msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    raw = q("""SELECT r.asset_id, r.ts, r.source, r.error, a.name, length(r.data) AS sz, r.data FROM topo_src r JOIN assets a ON a.id=r.asset_id ORDER BY a.name, r.source""")
    for r in raw:
        try: r["notes"] = "; ".join(json.loads(r["data"]).get("notes") or []) if r.get("data") else ""
        except ValueError: r["notes"] = ""
        r["label"] = LABEL.get(r["source"], r["source"]); r.pop("data", None)
    return render(request, "topology.html", u, g=graph(site), site=site, sites=[r["site"] for r in q("SELECT DISTINCT site FROM assets WHERE site IS NOT NULL AND site!='' ORDER BY site")],
                  raw=raw, elig=eligibility(), msg=msg, iv=setting("topo_interval_min") or "360", token_set=bool(setting("topo_api_token")), max_macs=setting("topo_access_max_macs") or "3", auto=setting("topo_enabled") == "1", link_types=X.LINK_TYPES, src_on=[k for k in SOURCES if k in enabled_sources()], srcs=sorted(SRC_LABEL.items(), key=lambda kv: kv[1].lower()))

@router.get("/topology.json")
def topo_json(site: str = "", u=Depends(user)): require(u, *ROLES); return JSONResponse(graph(site))

@router.post("/topology/collect")
def topo_collect(u=Depends(user), asset_id: str = Form(""), src_form: str = Form(""), src: list[str] = Form([])):
    require(u, "Network", "ISSO")
    en = None
    if src_form == "1":   # the Collection-sources panel was submitted: remember it, then collect only those sources
        en = [k for k in SOURCES if k in src]
        if not en: return go("/topology", "Turn on at least one collection source")
        setset("topo_sources", ",".join(en))
    s = collect_all(int(asset_id) if asset_id.isdigit() else None, en)
    audit(u, f"Topology: manual collection (snmp {s['snmp']['ok']}, device-api {s['api']['ok']}, ssh {s['ssh']['ok']}, config {s['config']['parsed']}, failed {s['snmp']['failed'] + s['api']['failed'] + s['ssh']['failed']}, links {s['links']})")
    msg = "Collected · " + P.format_banner(s)
    if s["errors"]: msg += " · Problems: " + "; ".join(s["errors"][:4])
    return go("/topology", msg)

@router.post("/topology/sources")
def topo_sources(u=Depends(user), src: list[str] = Form([])):
    require(u, "Network", "ISSO")
    en = [k for k in SOURCES if k in src]
    if not en: return go("/topology", "Turn on at least one collection source")
    setset("topo_sources", ",".join(en)); n = rebuild(set(en)); audit(u, "Topology: collection sources " + ",".join(en))
    return go("/topology", f"Sources saved ({len(en)} of {len(SOURCES)} on) · Links: {n}")


def _vg(site, links, hosts, hubs, iso):
    return X.view(graph(site), None if links is None else [x for x in links.split(",") if x], bool(hosts), bool(hubs), bool(iso))


@router.get("/topology/export.vsdx")
def topo_vsdx(site: str = "", links: str | None = None, hosts: int = 1, hubs: int = 1, iso: int = 0, layout: str = "tiered", pos: str = "", u=Depends(user)):
    """The visible map as a Visio file (opens in Microsoft Visio, imports into Lucidchart). pos = the browser's node positions as JSON {id: [x, y]}."""
    require(u, *ROLES)
    try: p = json.loads(pos[:20000]) if pos else {}
    except ValueError: p = {}
    data = X.vsdx_bytes(_vg(site, links, hosts, hubs, iso), p if isinstance(p, dict) else {}, "Topology map" + (f" - {site}" if site else ""))
    return Response(data, media_type="application/vnd.ms-visio.drawing", headers={"Content-Disposition": f'attachment; filename="topology-{dt.date.today():%Y%m%d}.vsdx"'})


@router.get("/topology/export/lucid.csv")
def topo_lucid(site: str = "", links: str | None = None, hosts: int = 1, hubs: int = 1, iso: int = 0, u=Depends(user)):
    """The visible map as a Lucidchart CSV import (Process / Network diagram columns)."""
    require(u, *ROLES)
    return Response(X.lucid_csv(_vg(site, links, hosts, hubs, iso), "Topology map" + (f" - {site}" if site else "")), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="topology-{dt.date.today():%Y%m%d}-lucidchart.csv"'})


@router.post("/topology/settings")
def topo_settings(u=Depends(user), interval: int = Form(360), max_macs: int = Form(3), auto: str = Form("")):
    require(u, "Network", "ISSO"); setset("topo_interval_min", str(max(15, interval))); setset("topo_access_max_macs", str(max(1, max_macs)))
    setset("topo_enabled", "1" if auto == "1" else "0"); audit(u, f"Topology: automatic collection {'ON' if auto == '1' else 'OFF'}"); rebuild(); return go("/topology", "Saved")

@router.post("/topology/token", response_class=HTMLResponse)
def topo_token(request: Request, u=Depends(user)):
    require(u); t = secrets.token_urlsafe(24); setset("topo_api_token", t); audit(u, "Topology: generated neighbor API token")
    r = topo_page(request, msg=f"Neighbor API token (shown once): {t}", u=u); r.headers["Cache-Control"] = "no-store"; return r

@router.post("/api/topology/neighbors")
async def topo_api(request: Request, x_topo_token: str = Header("")):
    tok = setting("topo_api_token")
    if not tok or not secrets.compare_digest(x_topo_token, tok): raise HTTPException(401, "bad X-Topo-Token")
    d = await request.json(); a = q("SELECT id FROM assets WHERE lower(name)=lower(?) OR ip=?", (d.get("device", ""), d.get("device", "")), one=True)
    if not a: raise HTTPException(404, "unknown device (asset name or IP)")
    store(a["id"], {k: d.get(k, []) for k in ("lldp", "cdp", "mndp", "arp", "mac", "ifaces", "routes")}, "push"); return {"ok": True, "links": len(q("SELECT id FROM topo_links"))}


# ── Pillar 90: Infrastructure Topology Discovery & Asset-Link Integrity Auditor
def audit_infra_topology_integrity(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    srcs = _db.q("SELECT asset_id, source, ts, error FROM topo_src")
    links = _db.q("SELECT id, a_asset, b_asset, b_name, proto, seen FROM topo_links")

    errored_sources = 0
    stale_sources = 0
    unmatched_neighbors = 0
    stale_links = 0
    findings = []

    for s in srcs:
        if (s.get("error") or "").strip():
            errored_sources += 1
            findings.append({"severity": "medium", "control": "NIST CM-8 / CIS 1.1",
                             "item": f"topo-src:asset:{s.get('asset_id')}:{s.get('source')}",
                             "issue": f"Topology discovery error: {(s.get('error') or '')[:80]}"})
        ts = (s.get("ts") or "").strip()
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if (now - dt).total_seconds() > 86400 * 14:
                    stale_sources += 1
            except Exception:
                pass

    for l in links:
        if l.get("b_asset") is None:
            unmatched_neighbors += 1
            findings.append({"severity": "high", "control": "NIST CM-8 / CISA BOD 23-01",
                             "item": f"topo-link:{l.get('id')}:neighbor:{l.get('b_name') or 'unknown'}",
                             "issue": "Discovered infrastructure neighbor is not linked to any managed CMDB asset"})
        seen = (l.get("seen") or "").strip()
        if seen:
            try:
                dt = datetime.fromisoformat(seen.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if (now - dt).total_seconds() > 86400 * 14:
                    stale_links += 1
            except Exception:
                pass

    if stale_sources > 0:
        findings.append({"severity": "medium", "control": "NIST CM-8",
                         "item": "topo-stale-sources",
                         "issue": f"{stale_sources} topology discovery sources are stale (>14d)"})

    score = max(0, 100 - min(unmatched_neighbors, 5) * 14 - min(errored_sources, 5) * 10 - min(stale_sources, 5) * 6 - min(stale_links, 5) * 3)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "infra_topology_integrity",
        "score": score,
        "grade": grade,
        "controls": ["NIST CM-8", "CISA BOD 23-01", "CIS v8 1.1", "CIS v8 12.1"],
        "summary": {
            "total_sources": len(srcs),
            "errored_sources": errored_sources,
            "stale_sources": stale_sources,
            "total_links": len(links),
            "unmatched_neighbors": unmatched_neighbors,
            "stale_links": stale_links,
        },
        "findings": findings[:50],
    }


def _infra_topology_integrity_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Infrastructure Topology Discovery & Asset-Link Integrity Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Discovery sources: {s['total_sources']} (errored: {s['errored_sources']}, stale >14d: {s['stale_sources']})",
        f"- Topology links: {s['total_links']} (unmatched CMDB neighbors: {s['unmatched_neighbors']}, stale >14d: {s['stale_links']})",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/infra-topology-integrity-audit")
def api_v1_infra_topology_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_infra_topology_integrity(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_infra_topology_integrity_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
