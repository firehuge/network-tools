"""Topology parsers (0.29.0): pure functions that turn read-only device output (PAN-OS XML, FortiOS / F5 iControl JSON, IOS-XE / VyOS /
RouterOS / pfSense show output) and stored configuration backups into one neutral shape, and infer links from it. No database, no network.

Neutral shape per device (every key optional):
  lldp / cdp / mndp : [{"local_port", "remote_name", "remote_port", "remote_ip"?}]
  arp               : [{"ip", "mac", "port"}]
  mac               : [{"mac", "port"}]                       (SNMP bridge table / neighbor API only)
  ifaces            : [{"name", "ip", "prefix"?}]             (prefix is an int, or missing when the device did not say)
  routes            : [{"dst", "gw", "iface"}]                (next hop is always an IPv4 address)"""
import ipaddress
_ZERO_IPV4 = str(ipaddress.IPv4Address(0))
import re, json, ipaddress
from ..safe_xml import safe_fromstring
import xml.etree.ElementTree as ET

IP4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_ip_re = re.compile(rf"^{IP4}$")
MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b")


def is_ip(s):
    return bool(s) and bool(_ip_re.match(str(s))) and all(int(x) < 256 for x in str(s).split("."))


def norm_mac(m):
    s = re.sub(r"[^0-9a-f]", "", str(m or "").lower())
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else ""


def mask_to_prefix(m):
    """255.255.255.252 / 0xfffffffc / 30 -> 30 (None when it is not a mask)."""
    m = str(m or "").strip()
    try:
        if m.startswith("0x"): return bin(int(m, 16)).count("1")
        if m.isdigit(): return int(m) if 0 <= int(m) <= 32 else None
        if is_ip(m): return ipaddress.ip_network("0.0.0.0/" + m).prefixlen
    except ValueError: return None
    return None


def cidr(ip, prefix):
    try: return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError: return None


def _split_cidr(s):
    s = str(s or "").strip().strip("'\"")
    ip, _, p = s.partition("/")
    if not is_ip(ip) or (p and not (p.isdigit() and int(p) <= 32)): return (None, None)
    return (ip, int(p) if p else None)


def _txt(e, tag):
    x = e.find(tag) if e is not None else None
    return (x.text or "").strip() if x is not None and x.text else ""


def _xml(text):
    t = text or ""
    i = t.find("<")
    if i < 0: return None
    try: return safe_fromstring(t[i:])
    except ET.ParseError: return None


# ------------------------------------------------------------------ PAN-OS (operational XML)
PAN_OPS = {"lldp": "<show><lldp><neighbors>all</neighbors></lldp></show>", "arp": "<show><arp><entry name='all'/></arp></show>",
           "ifaces": "<show><interface>all</interface></show>", "routes": "<show><routing><route></route></routing></show>"}


def parse_panos(kind, text):
    root = _xml(text)
    if root is None: return []
    out = []
    if kind == "lldp":
        for e in root.iter("entry"):
            nb = e.find("neighbors")
            if nb is None: continue
            for n in nb.findall("entry"):
                name = _txt(n, "system-name") or _txt(n, "chassis-id") or _txt(n, "management-address")
                if name: out.append({"local_port": e.get("name") or _txt(e, "interface"), "remote_name": name,
                                     "remote_port": _txt(n, "port-id") or _txt(n, "port-description"), "remote_ip": _txt(n, "management-address") if is_ip(_txt(n, "management-address")) else ""})
    elif kind == "arp":
        for e in root.iter("entry"):
            ip, mac = _txt(e, "ip"), norm_mac(_txt(e, "mac"))
            if is_ip(ip) and mac: out.append({"ip": ip, "mac": mac, "port": _txt(e, "interface")})
    elif kind == "ifaces":
        for e in root.iter("ifnet"):
            for i in e.findall("entry"):
                ip, p = _split_cidr(_txt(i, "ip"))
                if ip and _txt(i, "name"): out.append({"name": _txt(i, "name"), "ip": ip, "prefix": p})
    elif kind == "routes":
        for e in root.iter("entry"):
            gw = _txt(e, "nexthop")
            if is_ip(gw) and gw != _ZERO_IPV4 and _txt(e, "destination"):
                out.append({"dst": _txt(e, "destination"), "gw": gw, "iface": _txt(e, "interface")})
    return out


# ------------------------------------------------------------------ FortiOS (monitor API JSON)
FGT_PATHS = {"lldp": "/api/v2/monitor/network/lldp/neighbors", "arp": "/api/v2/monitor/network/arp",
             "ifaces": "/api/v2/monitor/system/interface?include_vlan=true", "routes": "/api/v2/monitor/router/ipv4"}


def _results(j):
    r = (j or {}).get("results") if isinstance(j, dict) else j
    return r if r is not None else []


def parse_fortigate(kind, j):
    r = _results(j); out = []
    if kind == "lldp":
        for p in (r if isinstance(r, list) else []):
            for n in p.get("neighbors") or p.get("neighbor") or []:
                name = n.get("system_name") or n.get("chassis_id") or ""
                if name: out.append({"local_port": p.get("port") or p.get("name") or "", "remote_name": name,
                                     "remote_port": n.get("port_id") or n.get("port_description") or "", "remote_ip": ""})
    elif kind == "arp":
        for e in (r if isinstance(r, list) else []):
            mac = norm_mac(e.get("mac"))
            if is_ip(e.get("ip")) and mac: out.append({"ip": e["ip"], "mac": mac, "port": e.get("interface") or ""})
    elif kind == "ifaces":
        items = list(r.values()) if isinstance(r, dict) else r
        for e in items:
            ip = e.get("ip"); p = mask_to_prefix(e.get("mask"))
            if is_ip(ip) and ip != _ZERO_IPV4 and e.get("name"): out.append({"name": e["name"], "ip": ip, "prefix": p})
    elif kind == "routes":
        for e in (r if isinstance(r, list) else []):
            gw = e.get("gateway")
            if is_ip(gw) and gw != _ZERO_IPV4: out.append({"dst": e.get("ip_mask") or "0.0.0.0/0", "gw": gw, "iface": e.get("interface") or ""})
    return out


# ------------------------------------------------------------------ F5 BIG-IP (iControl REST JSON)
F5_PATHS = {"arp": "/mgmt/tm/net/arp", "ifaces": "/mgmt/tm/net/self", "routes": "/mgmt/tm/net/route"}


def _leaf(s): return str(s or "").split("/")[-1]


def parse_f5(kind, j):
    items = (j or {}).get("items") or []; out = []
    if kind == "arp":
        for e in items:
            mac = norm_mac(e.get("macAddress"))
            if is_ip(e.get("ipAddress")) and mac: out.append({"ip": e["ipAddress"], "mac": mac, "port": _leaf(e.get("vlan"))})
    elif kind == "ifaces":
        for e in items:
            ip, p = _split_cidr(str(e.get("address") or "").split("%")[0])
            if ip: out.append({"name": _leaf(e.get("vlan")) or e.get("name") or "", "ip": ip, "prefix": p})
    elif kind == "routes":
        for e in items:
            gw = str(e.get("gw") or "").split("%")[0]
            if is_ip(gw): out.append({"dst": "0.0.0.0/0" if e.get("network") in ("default", None) else str(e["network"]).split("%")[0], "gw": gw, "iface": _leaf(e.get("tmInterface") or e.get("interface"))})
    return out


# ------------------------------------------------------------------ Cisco FTD (FDM REST JSON)
def parse_ftd_ifaces(j):
    out = []
    for e in (j or {}).get("items") or []:
        a = ((e.get("ipv4") or {}).get("ipAddress") or {})
        ip, mask = a.get("ipAddress"), a.get("netmask")
        if is_ip(ip): out.append({"name": e.get("name") or e.get("hardwareName") or "", "ip": ip, "prefix": mask_to_prefix(mask)})
    return out


def parse_ftd_routes(j, netobjs=None):
    out = []
    for e in (j or {}).get("items") or []:
        g = e.get("gateway") or {}
        gw = g.get("name") or ""
        gw = (netobjs or {}).get(gw, gw)
        if not is_ip(gw): continue
        nets = [(n.get("name") if isinstance(n, dict) else str(n)) for n in e.get("networks") or []]
        out.append({"dst": (netobjs or {}).get(nets[0], nets[0]) if nets else "0.0.0.0/0", "gw": gw, "iface": (e.get("iface") or {}).get("name") or ""})
    return out


# ------------------------------------------------------------------ SSH show output
IOS_CMDS = ("show lldp neighbors", "show cdp neighbors", "show ip arp", "show ip interface brief", "show ip interface | include line protocol|Internet address is", "show ip route")
VYOS_W = "/opt/vyatta/bin/vyatta-op-cmd-wrapper "
VYOS_CMDS = (VYOS_W + "show lldp neighbors", VYOS_W + "show arp", VYOS_W + "show interfaces", VYOS_W + "show ip route")
ROS_CMDS = ("/ip neighbor print terse", "/ip arp print terse", "/ip address print terse", "/ip route print terse")
JUNOS_CMDS = ("show arp no-resolve | no-more", "show interfaces terse | no-more")
PFS_CMDS = ("arp -an", "ifconfig", "netstat -rn -f inet", "lldpctl -f keyvalue 2>/dev/null")

_IFWORD = r"(?:[A-Za-z]+(?:Ethernet|Gig|Fas|Ten|Twe|For|Hun|Eth|Lo|Po|Vl|Tu|Mg|Gi|Te|Fa|Et|Se)[\w./-]*|(?:Gi|Te|Fa|Eth|Lo|Po|Vl|Tu|Mg|Se|Twe|Fo|Hu)[\w./-]*)"
_HDR = re.compile(r"(?i)^(\s*\(|device id|capability codes|total entries|protocol\s+address|-{3,}|\s*$|interface\s|address\s|destination|routing tables|internet:|gateway of last)")


def _ios_table(text, kind):
    """show lldp neighbors / show cdp neighbors tables: Device ID, local interface, hold-time, capability, [platform], port id. A long
    Device ID is printed on its own line, so a one-token line is held and joined with the next row."""
    out, held = [], None
    for ln in (text or "").splitlines():
        if _HDR.match(ln) or ln.startswith("%"): continue
        t = ln.split()
        if not t: continue
        if len(t) == 1 and not ln.startswith(" "): held = t[0]; continue
        if held and ln.startswith(" "): t = [held] + t; held = None
        elif held: held = None
        if kind == "cdp":
            m = re.match(r"^(\S+)\s+([A-Za-z]+\s?[\d/.]+)\s+\d+\s+(?:[A-Za-z]\s+)*\S*\s*(?:\S+\s+)?([A-Za-z]+\s?[\d/.]+)\s*$", " ".join(t))
            if m: out.append({"local_port": m.group(2).replace(" ", ""), "remote_name": m.group(1), "remote_port": m.group(3).replace(" ", "")})
        elif len(t) >= 4 and re.search(r"\d", t[1]):
            out.append({"local_port": t[1], "remote_name": t[0], "remote_port": t[-1]})
    return out


def _arp_generic(text):
    out = []
    for ln in (text or "").splitlines():
        m_ip = re.search(rf"\(?({IP4})\)?", ln); m_mac = MAC_RE.search(ln)
        if not (m_ip and m_mac) or "incomplete" in ln.lower(): continue
        iface = ""
        mi = re.search(r"\bon (\S+)", ln) or re.search(r"\bdev (\S+)", ln) or re.search(r"\b(eth\d[\w.]*|bond\d[\w.]*|br\d[\w.]*|wg\d+|tun\d+|vlan\d+|Vlan\d+|\w*[Ee]thernet\d[\w./]*|[A-Za-z]{2,3}\d[\d/.]*)\s*$", ln.strip())
        if mi: iface = mi.group(1)
        mac = norm_mac(m_mac.group(0))
        if mac and is_ip(m_ip.group(1)): out.append({"ip": m_ip.group(1), "mac": mac, "port": iface})
    return out


def _routes_via(text):
    """FRR / IOS style 'S>* 10.0.0.0/24 [1/0] via 10.1.1.2, eth0' (+ continuation lines '  [110/20] via ...')."""
    out, dst = [], None
    for ln in (text or "").splitlines():
        m = re.match(rf"^\s*([A-Za-z][A-Za-z0-9>*+%]*(?:\s[A-Z]\d)?)\s+({IP4}(?:/\d+)?)\s*(.*)$", ln)
        if m: dst, tail = m.group(2), m.group(3)
        else:
            m = re.match(r"^\s+\[\d+/\d+\]\s*(.*)$", ln)
            if not (m and dst): continue
            tail = m.group(1)
        g = re.search(rf"via\s+({IP4})(.*)$", tail)
        if not g: continue
        iface = next((p.strip() for p in g.group(2).split(",") if re.match(r"^[A-Za-z][\w./-]*$", p.strip()) and not p.strip().startswith("weight")), "")
        out.append({"dst": dst, "gw": g.group(1), "iface": iface})
    return out


def parse_iosxe(outs):
    """outs: {command: text}. 'show ip interface | include' gives prefixes; the brief table fills addresses it missed."""
    r = {"lldp": _ios_table(outs.get(IOS_CMDS[0], ""), "lldp"), "cdp": _ios_table(outs.get(IOS_CMDS[1], ""), "cdp"), "arp": [], "ifaces": [], "routes": _routes_via(outs.get(IOS_CMDS[5], ""))}
    for ln in (outs.get(IOS_CMDS[2], "") or "").splitlines():
        t = ln.split()
        if len(t) >= 6 and t[0] == "Internet" and is_ip(t[1]) and norm_mac(t[3]): r["arp"].append({"ip": t[1], "mac": norm_mac(t[3]), "port": t[-1]})
    cur = None
    for ln in (outs.get(IOS_CMDS[4], "") or "").splitlines():
        m = re.match(r"^(\S+) is .*line protocol", ln)
        if m: cur = m.group(1); continue
        m = re.search(rf"Internet address is ({IP4})/(\d+)", ln)
        if m and cur: r["ifaces"].append({"name": cur, "ip": m.group(1), "prefix": int(m.group(2))})
    have = {i["ip"] for i in r["ifaces"]}
    for ln in (outs.get(IOS_CMDS[3], "") or "").splitlines():
        t = ln.split()
        if len(t) >= 6 and is_ip(t[1]) and t[1] not in have: r["ifaces"].append({"name": t[0], "ip": t[1], "prefix": None})
    return r


def parse_vyos(outs):
    r = {"lldp": [], "arp": _arp_generic(outs.get(VYOS_CMDS[1], "")), "ifaces": [], "routes": _routes_via(outs.get(VYOS_CMDS[3], ""))}
    for ln in (outs.get(VYOS_CMDS[0], "") or "").splitlines():
        t = ln.split()
        if _HDR.match(ln) or len(t) < 3 or ln.startswith(("Capability", "Device")): continue
        if re.match(r"^[A-Za-z0-9_.-]+$", t[0]) and re.match(r"^(eth|bond|br|lo|wg|tun|vti)\w*", t[1] if len(t) > 1 else ""):
            r["lldp"].append({"local_port": t[1], "remote_name": t[0], "remote_port": t[-1]})
    cur = None
    for ln in (outs.get(VYOS_CMDS[2], "") or "").splitlines():
        m = re.match(rf"^(\S+)\s+({IP4})/(\d+)\b", ln)
        if m: cur = m.group(1); r["ifaces"].append({"name": cur, "ip": m.group(2), "prefix": int(m.group(3))}); continue
        m = re.match(r"^(\S+)\s+-\s", ln)
        if m: cur = m.group(1); continue
        m = re.match(rf"^\s+({IP4})/(\d+)\b", ln)
        if m and cur: r["ifaces"].append({"name": cur, "ip": m.group(1), "prefix": int(m.group(2))})
    return r


def _kv(line):
    return {k: v.strip('"') for k, v in re.findall(r'([\w-]+)=("[^"]*"|\S+)', line)}


def _ros_off(ln):
    m = re.match(r"^\s*\d+\s+((?:[A-Z]+\s+)*)[\w-]+=", ln)
    return bool(m and "X" in m.group(1).split())


def parse_ros(outs):
    r = {"lldp": [], "cdp": [], "mndp": [], "arp": [], "ifaces": [], "routes": []}
    for ln in (outs.get(ROS_CMDS[0], "") or "").splitlines():
        d = _kv(ln)
        name = d.get("identity") or d.get("address4") or d.get("address") or d.get("mac-address")
        if not name or not d.get("interface"): continue
        by = d.get("discovered-by", "")
        key = "lldp" if "lldp" in by else "cdp" if "cdp" in by else "mndp"
        r[key].append({"local_port": d["interface"].split(",")[0], "remote_name": name, "remote_port": d.get("interface-name") or d.get("port-id") or "",
                       "remote_ip": d.get("address4") or (d.get("address") if is_ip(d.get("address")) else "")})
    for ln in (outs.get(ROS_CMDS[1], "") or "").splitlines():
        d = _kv(ln)
        if is_ip(d.get("address")) and norm_mac(d.get("mac-address")): r["arp"].append({"ip": d["address"], "mac": norm_mac(d["mac-address"]), "port": d.get("interface", "")})
    for ln in (outs.get(ROS_CMDS[2], "") or "").splitlines():
        d = _kv(ln); ip, p = _split_cidr(d.get("address"))
        if ip and not _ros_off(ln): r["ifaces"].append({"name": d.get("actual-interface") or d.get("interface", ""), "ip": ip, "prefix": p})
    for ln in (outs.get(ROS_CMDS[3], "") or "").splitlines():
        d = _kv(ln)
        if is_ip(d.get("gateway")) and not _ros_off(ln): r["routes"].append({"dst": d.get("dst-address", "0.0.0.0/0"), "gw": d["gateway"], "iface": ""})
    return r


_JUNOS_SKIP = re.compile(r"^(lo0\.1638\d|lo0\.32768|sp-|fxp1|em\d|bme)")


def parse_junos(outs):
    """Junos 'show arp no-resolve' (MAC, IP, interface, flags) and 'show interfaces terse' (inet rows; continuation lines belong to the last name).
    Internal addresses (lo0.16384/16385, sp-*) are skipped. LLDP and routes are not read yet."""
    r = {"lldp": [], "arp": [], "ifaces": [], "routes": []}
    for ln in (outs.get(JUNOS_CMDS[0], "") or "").splitlines():
        t = ln.split()
        if len(t) >= 3 and norm_mac(t[0]) and is_ip(t[1]): r["arp"].append({"ip": t[1], "mac": norm_mac(t[0]), "port": t[2]})
    cur = None
    for ln in (outs.get(JUNOS_CMDS[1], "") or "").splitlines():
        hm = re.match(r"^(\S+)\s+(?:up|down)\s+(?:up|down)\b", ln)
        if hm: cur = hm.group(1)
        if not cur or _JUNOS_SKIP.match(cur): continue
        m = re.search(rf"\binet\s+({IP4})(?:/(\d+))?(?:\s|$)", ln) or (None if hm else re.match(rf"^\s+({IP4})(?:/(\d+))?(?:\s|$)", ln))
        if m and not m.group(1).startswith("127."): r["ifaces"].append({"name": cur, "ip": m.group(1), "prefix": int(m.group(2)) if m.group(2) else None})
    return r


def parse_pfsense(outs):
    r = {"lldp": [], "arp": [], "ifaces": [], "routes": []}
    for ln in (outs.get(PFS_CMDS[0], "") or "").splitlines():
        m = re.match(rf"^\S+ \(({IP4})\) at (\S+) on (\S+)", ln)
        if m and norm_mac(m.group(2)): r["arp"].append({"ip": m.group(1), "mac": norm_mac(m.group(2)), "port": m.group(3)})
    cur = None
    for ln in (outs.get(PFS_CMDS[1], "") or "").splitlines():
        m = re.match(r"^(\S+?):\s+flags=", ln)
        if m: cur = m.group(1); continue
        m = re.match(rf"^\s+inet ({IP4}) netmask (\S+)", ln)
        if m and cur: r["ifaces"].append({"name": cur, "ip": m.group(1), "prefix": mask_to_prefix(m.group(2))})
    inet = (outs.get(PFS_CMDS[2], "") or "").split("Internet6:")[0]
    for ln in inet.splitlines():
        t = ln.split()
        if len(t) >= 4 and is_ip(t[1]) and "G" in t[2]:
            dst = "0.0.0.0/0" if t[0] == "default" else t[0]
            r["routes"].append({"dst": dst, "gw": t[1], "iface": t[3]})
    kv = {}
    for ln in (outs.get(PFS_CMDS[3], "") or "").splitlines():
        m = re.match(r"^lldp\.(\S+?)\.(chassis\.name|port\.ifname|port\.descr)=(.*)$", ln)
        if m: kv.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip()
    for loc, d in kv.items():
        if d.get("chassis.name"): r["lldp"].append({"local_port": loc, "remote_name": d["chassis.name"], "remote_port": d.get("port.ifname") or d.get("port.descr", "")})
    return r


# ------------------------------------------------------------------ stored configuration backups (offline)
def config_panos(text):
    root = _xml(text)
    if root is None: return {"ifaces": [], "routes": []}
    par = {c: p for p in root.iter() for c in p}
    ifaces, routes = [], []
    for ipel in root.iter("ip"):
        for e in ipel.findall("entry"):
            ip, p = _split_cidr(e.get("name"))
            if not ip: continue
            a, nm = par.get(ipel), None
            while a is not None:
                if a.tag == "entry" and re.match(r"^(ethernet|ae|loopback|tunnel|vlan)", a.get("name") or ""): nm = a.get("name"); break
                a = par.get(a)
            if nm: ifaces.append({"name": nm, "ip": ip, "prefix": p if p is not None else 32})
    for sr in root.iter("static-route"):
        for e in sr.findall("entry"):
            gw = _txt(e.find("nexthop"), "ip-address") if e.find("nexthop") is not None else ""
            if is_ip(gw): routes.append({"dst": _txt(e, "destination") or "0.0.0.0/0", "gw": gw, "iface": _txt(e, "interface")})
    return {"ifaces": ifaces, "routes": routes}


def config_fortigate(text):
    ifaces, routes = [], []
    stack, cur = [], None
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if ln.startswith("config "): stack.append(ln[7:].strip()); cur = None; continue
        if ln == "end":
            if stack: stack.pop()
            cur = None; continue
        level = len(stack) - (1 if stack and stack[0] in ("global", "vdom") else 0)
        if level != 1 or not stack: continue
        sec = stack[-1]
        m = re.match(r'^edit "?([^"]+)"?$', ln)
        if m: cur = {"name": m.group(1)}; continue
        if ln == "next":
            if cur is not None and sec == "router static" and is_ip(cur.get("gateway")) and cur["gateway"] != _ZERO_IPV4:
                routes.append({"dst": cur.get("dst") or "0.0.0.0/0", "gw": cur["gateway"], "iface": cur.get("device", "")})
            cur = None; continue
        m = re.match(r'^set (\S+) (.+)$', ln)
        if not (m and cur is not None): continue
        k, v = m.group(1), m.group(2).strip().strip('"')
        if sec == "system interface" and k == "ip":
            t = v.split()
            if len(t) == 2 and is_ip(t[0]) and t[0] != _ZERO_IPV4: ifaces.append({"name": cur["name"], "ip": t[0], "prefix": mask_to_prefix(t[1])})
        elif sec == "router static":
            if k == "dst":
                t = v.split(); cur["dst"] = cidr(t[0], mask_to_prefix(t[1])) if len(t) == 2 else v
            else: cur[k] = v
    return {"ifaces": ifaces, "routes": routes}


def config_f5(text):
    ifaces, routes = [], []
    for m in re.finditer(r"(?ms)^net self (\S+) \{(.*?)^\}", text or ""):
        a = re.search(r"^\s+address (\S+)", m.group(2), re.M); v = re.search(r"^\s+vlan (\S+)", m.group(2), re.M)
        ip, p = _split_cidr((a.group(1) if a else "").split("%")[0])
        if ip: ifaces.append({"name": _leaf(v.group(1)) if v else _leaf(m.group(1)), "ip": ip, "prefix": p})
    for m in re.finditer(r"(?ms)^net route (\S+) \{(.*?)^\}", text or ""):
        g = re.search(r"^\s+gw (\S+)", m.group(2), re.M); n = re.search(r"^\s+network (\S+)", m.group(2), re.M)
        gw = (g.group(1) if g else "").split("%")[0]
        if is_ip(gw): routes.append({"dst": "0.0.0.0/0" if not n or n.group(1) == "default" else n.group(1).split("%")[0], "gw": gw, "iface": ""})
    return {"ifaces": ifaces, "routes": routes}


def config_cisco(text):
    ifaces, routes, cur = [], [], None
    for ln in (text or "").splitlines():
        m = re.match(r"^interface (\S+)", ln)
        if m: cur = m.group(1); continue
        if ln and not ln.startswith(" "): cur = None if not ln.startswith("!") else cur
        m = re.match(rf"^\s+ip address ({IP4}) ({IP4})", ln)
        if m and cur: ifaces.append({"name": cur, "ip": m.group(1), "prefix": mask_to_prefix(m.group(2))})
        m = re.match(rf"^ip route ({IP4}) ({IP4}) ({IP4})\b", ln)
        if m: routes.append({"dst": cidr(m.group(1), mask_to_prefix(m.group(2))) or m.group(1), "gw": m.group(3), "iface": ""})
    return {"ifaces": ifaces, "routes": routes}


def config_vyos(text):
    ifaces, routes = [], []
    for ln in (text or "").splitlines():
        m = re.match(rf"^set interfaces (\w+) (\S+) (?:vif (\d+) )?address '?({IP4})/(\d+)'?", ln)
        if m: ifaces.append({"name": m.group(2) + (f".{m.group(3)}" if m.group(3) else ""), "ip": m.group(4), "prefix": int(m.group(5))}); continue
        m = re.match(rf"^set protocols static route ({IP4}/\d+) next-hop '?({IP4})'?", ln)
        if m: routes.append({"dst": m.group(1), "gw": m.group(2), "iface": ""})
    return {"ifaces": ifaces, "routes": routes}


def config_mikrotik(text):
    ifaces, routes = [], []
    for ln in (text or "").splitlines():
        if ln.startswith("/ip address add"):
            d = _kv(ln); ip, p = _split_cidr(d.get("address"))
            if ip and "disabled=yes" not in ln: ifaces.append({"name": d.get("interface", ""), "ip": ip, "prefix": p})
        elif ln.startswith("/ip route add"):
            d = _kv(ln)
            if is_ip(d.get("gateway")) and "disabled=yes" not in ln: routes.append({"dst": d.get("dst-address", "0.0.0.0/0"), "gw": d["gateway"], "iface": ""})
    return {"ifaces": ifaces, "routes": routes}


def config_pfsense(text):
    root = _xml(text)
    if root is None: return {"ifaces": [], "routes": []}
    ifaces, routes, gws = [], [], {}
    ifs = root.find("interfaces")
    for e in (list(ifs) if ifs is not None else []):
        ip, sn = _txt(e, "ipaddr"), _txt(e, "subnet")
        if is_ip(ip): ifaces.append({"name": _txt(e, "if") or e.tag, "ip": ip, "prefix": int(sn) if sn.isdigit() else None})
    for g in root.iter("gateway_item"):
        gw = _txt(g, "gateway")
        if is_ip(gw):
            gws[_txt(g, "name")] = gw; routes.append({"dst": "0.0.0.0/0", "gw": gw, "iface": _txt(g, "interface")})
    for r in root.iter("route"):
        gw = gws.get(_txt(r, "gateway"))
        if gw and _txt(r, "network"): routes.append({"dst": _txt(r, "network"), "gw": gw, "iface": ""})
    return {"ifaces": ifaces, "routes": routes}


CONFIG_PARSERS = {"paloalto": config_panos, "fortinet": config_fortigate, "f5": config_f5, "cisco": config_cisco, "vyos": config_vyos, "mikrotik": config_mikrotik, "pfsense": config_pfsense}


def sniff_vendor(text):
    t = (text or "")[:6000]
    if re.search(r"<config\b|<response\b", t) and "pfsense" not in t[:3000].lower(): return "paloalto"
    if "<pfsense>" in t or "<pfsense " in t: return "pfsense"
    if "#config-version=" in t or re.search(r"(?m)^config system global", t): return "fortinet"
    if re.search(r"(?m)^set (interfaces|system) ", t): return "vyos"
    if re.search(r"(?m)^/(ip|interface|system) ", t) or "# MMIT_CMD /" in t: return "mikrotik"
    if re.search(r"(?m)^(ltm|net|sys) ", t): return "f5"
    if re.search(r"(?m)^(hostname|interface) ", t): return "cisco"
    return ""


def parse_config(vendor, text):
    fn = CONFIG_PARSERS.get(vendor) or CONFIG_PARSERS.get(sniff_vendor(text))
    return fn(text) if fn else {"ifaces": [], "routes": []}


def is_panorama(a):
    """Panorama (management server): its configuration holds device-group and template objects for MANAGED firewalls, not its own links."""
    return "panorama" in " ".join(str(a.get(k) or "") for k in ("name", "model", "type", "hostname")).lower()


# ------------------------------------------------------------------ banner
def format_banner(s):
    """One-line per-source summary for the Collect result: skipped sources say why, sources switched off say so."""
    off = set(s.get("off") or ())
    def part(key, label, d):
        if key in off: return f"{label}: off"
        if not d.get("eligible") and not d.get("ok") and not d.get("failed"):
            return f"{label}: 0 ({d.get('why') or 'none eligible'})"
        t = f"{label}: {d.get('ok', 0)} ok"
        if d.get("failed"): t += f", {d['failed']} failed"
        if d.get("skipped"): t += f", {d['skipped']} skipped"
        return t
    cnt = lambda key, label, v, word: f"{label}: off" if key in off else f"{label}: {v}{word}"
    parts = [part("snmp", "SNMPv3", s.get("snmp", {})), part("api", "Device API", s.get("api", {})), part("ssh", "SSH", s.get("ssh", {})),
             cnt("config", "Config backups", s.get("config", {}).get("parsed", 0), " parsed"), cnt("ipam", "IPAM subnets", s.get("ipam", 0), ""),
             cnt("dcim", "DCIM cables", s.get("dcim", 0), ""), cnt("ipsec", "IPsec tunnels", s.get("ipsec", 0), ""), f"Links: {s.get('links', 0)}"]
    return " · ".join(parts)
