import ipaddress
"""Firewall rule analyzer: parse PAN-OS (XML or set format), FortiGate (CLI) or CSV rulebases; find any-any / overly permissive, shadowed, redundant,
unused (hit counts) and disabled rules; turn selected cleanup recommendations into a change."""
import re, io, csv, json, ipaddress, datetime as dt, xml.etree.ElementTree as ET, httpx
from ..safe_xml import safe_fromstring
from fastapi import APIRouter, Request, Form, UploadFile, File, HTTPException, Depends
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import netcfg
from .. import security as sec

SCHEMA = """CREATE TABLE IF NOT EXISTS fw_analyses(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, fmt TEXT, source TEXT, version_id INTEGER, nrules INTEGER,
  rules TEXT, findings TEXT, hits_source TEXT, who TEXT, change_id INTEGER);"""
router = APIRouter()
ROLES = ("Network", "ISSO")
ANY = "any"
PORTS = {"http": "tcp/80", "https": "tcp/443", "ssh": "tcp/22", "telnet": "tcp/23", "ftp": "tcp/21", "smtp": "tcp/25", "dns": "udp/53", "rdp": "tcp/3389",
         "snmp": "udp/161", "ntp": "udp/123", "ldap": "tcp/389", "ldaps": "tcp/636", "smb": "tcp/445", "mysql": "tcp/3306", "mssql": "tcp/1433",
         "service-http": "tcp/80", "service-https": "tcp/443", "ping": "icmp/0", "all_icmp": "icmp/0", "all": ANY, "application-default": ANY}
SEV = {"any-any": "Critical", "shadowed": "High", "permissive": "High", "redundant": "Medium", "unused": "Medium", "stale": "Low", "disabled": "Low"}

# ---------- parsing ----------
def _members(e, tag):
    x = e.find(tag)
    return [m.text.strip() for m in x.findall("member") if m.text] if x is not None else [ANY]

def parse_pan_xml(text):
    root = safe_fromstring(text[text.find("<"):])
    addrs, groups, svcs = {}, {}, {}
    for e in root.iter("address"):
        for a in e.findall("entry"):
            v = a.findtext("ip-netmask") or a.findtext("ip-range") or a.findtext("fqdn")
            if v: addrs[a.get("name")] = [v.strip()]
    for e in root.iter("address-group"):
        for g in e.findall("entry"): groups[g.get("name")] = _members(g, "static")
    for e in root.iter("service"):
        for s in e.findall("entry"):
            for p in ("tcp", "udp"):
                pt = s.findtext(f"protocol/{p}/port")
                if pt: svcs[s.get("name")] = [f"{p}/{x}" for x in pt.split(",")]
    rules = []
    for rb in root.iter("security"):
        rs = rb.find("rules")
        if rs is None: continue
        for r in rs.findall("entry"):
            rules.append({"name": r.get("name"), "from": _members(r, "from"), "to": _members(r, "to"), "src": _members(r, "source"), "dst": _members(r, "destination"),
                          "svc": _members(r, "service"), "app": _members(r, "application"), "action": (r.findtext("action") or "allow").strip(),
                          "enabled": (r.findtext("disabled") or "no").strip() != "yes"})
    return rules, addrs, groups, svcs

def _setvals(s):
    s = s.strip()
    if s.startswith("["): return [x for x in s.strip("[] ").split() if x]
    return [x.strip('"') for x in re.findall(r'"[^"]*"|\S+', s)]

def parse_pan_set(text):
    rules, addrs, groups, svcs, order = {}, {}, {}, {}, []
    for l in text.splitlines():
        m = re.match(r"set (?:.*?\s)?rulebase security rules (\"[^\"]+\"|\S+) (\S+) (.+)$", l.strip())
        if m:
            n, k, v = m.group(1).strip('"'), m.group(2), m.group(3)
            if n not in rules: rules[n] = {"name": n, "from": [ANY], "to": [ANY], "src": [ANY], "dst": [ANY], "svc": [ANY], "app": [ANY], "action": "allow", "enabled": True}; order.append(n)
            key = {"from": "from", "to": "to", "source": "src", "destination": "dst", "service": "svc", "application": "app"}.get(k)
            if key: rules[n][key] = _setvals(v)
            elif k == "action": rules[n]["action"] = v.strip()
            elif k == "disabled": rules[n]["enabled"] = v.strip() != "yes"
            continue
        m = re.match(r"set (?:.*?\s)?address (\"[^\"]+\"|\S+) (ip-netmask|ip-range|fqdn) (\S+)", l.strip())
        if m: addrs[m.group(1).strip('"')] = [m.group(3)]; continue
        m = re.match(r"set (?:.*?\s)?address-group (\"[^\"]+\"|\S+) static (.+)", l.strip())
        if m: groups[m.group(1).strip('"')] = _setvals(m.group(2)); continue
        m = re.match(r"set (?:.*?\s)?service (\"[^\"]+\"|\S+) protocol (tcp|udp) port (\S+)", l.strip())
        if m: svcs[m.group(1).strip('"')] = [f"{m.group(2)}/{x}" for x in m.group(3).split(",")]
    return [rules[n] for n in order], addrs, groups, svcs

# FortiOS built-in address object names that always exist (not geography codes — those are real objects when present).
FGT_BUILTIN_ADDRS = frozenset({"all", "none", "FABRIC_DEVICE", "FIREWALL_AUTH_PORTAL_ADDRESS"})
# Common SSL-VPN portal tunnel address objects FortiOS creates with SSL-VPN; treat as known when referenced even if
# the address stanza was omitted from a partial backup (full backups still parse them as normal address objects).
FGT_SSLVPN_ADDRS = frozenset({"SSLVPN_TUNNEL_ADDR1", "SSLVPN_TUNNEL_ADDR2", "SSLVPN_TUNNEL_IPv6_ADDR1", "SSLVPN_TUNNEL_IPv6_ADDR2"})

def parse_fortigate(text):
    """Parse FortiGate CLI config into rules + address/group/service maps.
    Address coverage includes subnet/iprange/fqdn/geography/wildcard/mac/dynamic objects plus VIP, VIP group, and IP pool
    names (policies often reference VIPs as dstaddr). Built-in and SSL-VPN tunnel names are recorded as known."""
    # Section stack: FortiOS "show full-configuration" nests blocks (e.g. config quic / config realservers
    # under firewall vip). A single sect flag was cleared on the inner "end", so later VIP/address
    # names in the same parent were never registered and policy refs were marked unresolved.
    rules, addrs, groups, svcs, stack, cur = [], {}, {}, {}, [], None
    for raw in text.splitlines():
        l = raw.strip()
        if l.startswith("config "):
            stack.append(l[7:].strip()); continue
        if l == "end":
            if stack: stack.pop()
            continue
        sect = stack[-1] if stack else None
        m = re.match(r'edit (?:"([^"]+)"|(\S+))', l)
        if m:
            name = m.group(1) or m.group(2)
            if sect == "firewall policy":
                cur = {"name": name, "id": name, "from": [ANY], "to": [ANY], "src": [ANY], "dst": [ANY], "svc": [ANY], "app": [ANY], "action": "deny", "enabled": True}
                rules.append(cur)
            else:
                cur = {"_name": name}
                # Register VIP / VIPGRP / IPPOOL names as address-like so policy refs resolve.
                if sect in ("firewall vip", "firewall vipgrp", "firewall ippool") and name:
                    addrs.setdefault(name, [f"vip:{name}"])
            continue
        if l == "next": cur = None; continue
        m = re.match(r"set (\S+) (.+)$", l)
        if not (m and cur is not None): continue
        k, v = m.group(1), _setvals(m.group(2))
        if sect == "firewall policy":
            key = {"srcintf": "from", "dstintf": "to", "srcaddr": "src", "dstaddr": "dst", "service": "svc", "application": "app"}.get(k)
            if key: cur[key] = [ANY if x.lower() in ("all", "any") else x for x in v]
            elif k == "action": cur["action"] = "allow" if v[0] == "accept" else v[0]
            elif k == "status": cur["enabled"] = v[0] != "disable"
            elif k == "name": cur["name"] = f"{v[0]} (id {cur['id']})"
        elif sect == "firewall address":
            name = cur["_name"]
            if k == "subnet" and len(v) >= 2:
                try: addrs[name] = [str(ipaddress.ip_network(f"{v[0]}/{v[1]}", strict=False))]
                except ValueError: addrs[name] = v
            elif k == "subnet": addrs[name] = v
            elif k == "type":
                # Ensure non-subnet address objects (iprange/fqdn/geography/wildcard-fqdn/mac/dynamic) are known even
                # before their value line is seen — policies reference the object name, not the type.
                addrs.setdefault(name, [f"addr:{name}"])
            elif k in ("start-ip", "end-ip", "fqdn", "wildcard", "wildcard-fqdn", "macaddr", "country", "sub-type"):
                addrs.setdefault(name, [f"addr:{name}"])
                if k == "start-ip" and v: addrs[name] = [v[0]]  # refined when end-ip arrives
                if k == "end-ip" and v and addrs.get(name) and not str(addrs[name][0]).startswith("addr:"):
                    try:
                        a, b = addrs[name][0], v[0]
                        addrs[name] = [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b))]
                    except ValueError: pass
                if k == "fqdn" and v: addrs[name] = [f"fqdn:{v[0]}"]
                if k == "country" and v: addrs[name] = [f"geo:{v[0]}"]
            elif k == "associated-interface" and name not in addrs:
                addrs[name] = [f"addr:{name}"]
        elif sect == "firewall addrgrp" and k == "member": groups[cur["_name"]] = v
        elif sect == "firewall vipgrp" and k == "member": groups[cur["_name"]] = v
        elif sect == "firewall vip" and k in ("extip", "mappedip"):
            addrs.setdefault(cur["_name"], [f"vip:{cur['_name']}"])
        elif sect == "firewall ippool" and k in ("startip", "endip", "type"):
            addrs.setdefault(cur["_name"], [f"ippool:{cur['_name']}"])
        elif sect == "firewall service custom" and k in ("tcp-portrange", "udp-portrange"):
            svcs.setdefault(cur["_name"], []).extend(f"{k[:3]}/{x.split(':')[0]}" for x in v)
    # Built-ins always resolvable; SSL-VPN tunnel addrs if SSL-VPN config present or already referenced names exist.
    for b in FGT_BUILTIN_ADDRS:
        addrs.setdefault(b, [b])
    if re.search(r"^\s*config vpn ssl settings\s*$", text, re.M) or any(n in text for n in FGT_SSLVPN_ADDRS):
        for b in FGT_SSLVPN_ADDRS:
            addrs.setdefault(b, [f"sslvpn:{b}"])
    return rules, addrs, groups, svcs

def parse_csv(text):
    rules = []
    for r in csv.DictReader(io.StringIO(text.lstrip("\ufeff"))):
        r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
        sp = lambda k: [x.strip() for x in re.split(r"[;,\s]+", r.get(k) or "any") if x.strip()] or [ANY]
        rr = {"name": r.get("name") or r.get("rule") or f"rule{len(rules)+1}", "from": sp("from"), "to": sp("to"), "src": sp("source"), "dst": sp("destination"),
              "svc": sp("service"), "app": sp("application"), "action": (r.get("action") or "allow").lower().replace("accept", "allow"),
              "enabled": (r.get("enabled") or "yes").lower() not in ("no", "false", "0", "disabled")}
        if r.get("hits", "") != "": rr["hits"] = int(float(r["hits"]))
        if r.get("last_hit"): rr["last_hit"] = r["last_hit"]
        rules.append(rr)
    return rules, {}, {}, {}

def detect_format(text):
    t = text.lstrip("\ufeff").lstrip()
    if t.startswith("<"):
        if "<pfsense" in t[:4096].lower():
            return "pfsense"
        return "pan-xml"
    if re.search(r"^\s*config firewall policy", text, re.M): return "fortigate"
    if re.search(r"rulebase security rules", text): return "pan-set"
    if re.match(r"[\w\" ]+,", t.splitlines()[0] if t else ""): return "csv"
    raise ValueError("unrecognised rulebase format (expected PAN-OS XML/set, FortiGate CLI, or CSV)")

def _cidr(a, m=None):
    try: return str(ipaddress.ip_network(f"{a}/{m}" if m else a, strict=False))
    except ValueError: return a

def parse_ios(text):
    """Cisco IOS / IOS-XE: named + numbered extended ACLs (each ACE = one rule), object-group network/service.
    'from' = interfaces/direction the ACL is applied on (ip access-group), else the ACL name."""
    rules, addrs, groups, svcs, applied = [], {}, {}, {}, {}
    cur_if = None
    for raw in text.splitlines():
        m = re.match(r"^interface (\S+)", raw)
        if m: cur_if = m.group(1); continue
        if raw and not raw[0].isspace(): cur_if = None
        m = re.match(r"^\s+ip access-group (\S+) (in|out)", raw)
        if m and cur_if: applied.setdefault(m.group(1), []).append(f"{cur_if}:{m.group(2)}")
    def tok_addr(t, i):
        w = t[i] if i < len(t) else "any"
        if w == "any": return ANY, i + 1
        if w == "host": return t[i + 1], i + 2
        if w == "object-group": return t[i + 1], i + 2
        if i + 1 < len(t) and re.match(r"\d+\.\d+\.\d+\.\d+$", t[i + 1]):   # addr wildcard
            try: return str(ipaddress.ip_network(f"{w}/{'.'.join(str(255 - int(o)) for o in t[i + 1].split('.'))}", strict=False)), i + 2
            except ValueError: return f"{w} {t[i + 1]}", i + 2
        return w, i + 1
    def port(t, i):
        if i < len(t) and t[i] in ("eq", "range", "gt", "lt", "neq"):
            if t[i] == "range": return "-".join(t[i + 1:i + 3]), i + 3
            return (t[i + 1] if t[i] == "eq" else f"{t[i]} {t[i + 1]}"), i + 2
        return None, i
    def ace(acl, seq, line):
        t = line.split()
        if not t or t[0] not in ("permit", "deny"): return
        act = "allow" if t[0] == "permit" else "deny"; proto = t[1] if len(t) > 1 else "ip"; i = 2
        if proto == "object-group": proto = t[2]; i = 3
        src, i = tok_addr(t, i); sp, i = port(t, i); dst, i = tok_addr(t, i); dp, i = port(t, i)
        svc = ANY if proto in ("ip", "ipv6") and not dp else (f"{proto}/{PORTS.get(dp, dp).split('/')[-1]}" if dp else proto)
        where = applied.get(acl) or [acl]
        rules.append({"name": f"{acl} {seq}", "id": f"{acl}:{seq}", "from": where, "to": [ANY], "src": [src], "dst": [dst], "svc": [svc],
                      "app": [ANY], "action": act, "enabled": "inactive" not in t})
    acl, grp, seq = None, None, 0
    for raw in text.splitlines():
        m = re.match(r"^ip access-list extended (\S+)", raw)
        if m: acl, grp, seq = m.group(1), None, 0; continue
        m = re.match(r"^object-group network (\S+)", raw)
        if m: grp, acl = m.group(1), None; groups[grp] = []; continue
        m = re.match(r"^access-list (\d+) (permit|deny) (.+)$", raw)
        if m and int(m.group(1)) >= 100:
            n = sum(1 for r in rules if r["id"].startswith(m.group(1) + ":")) + 1; ace(m.group(1), n * 10, f"{m.group(2)} {m.group(3)}"); continue
        if raw and not raw[0].isspace(): acl = grp = None; continue
        l = raw.strip()
        if acl:
            m = re.match(r"^(\d+) (.+)$", l)
            if m: ace(acl, int(m.group(1)), m.group(2))
            elif l.startswith(("permit", "deny")): seq += 10; ace(acl, seq, l)
        elif grp:
            t = l.split()
            if t[:1] == ["host"]: groups[grp].append(t[1]); addrs.setdefault(t[1], [t[1]])
            elif t[:1] == ["group-object"]: groups[grp].append(t[1])
            elif len(t) == 2 and re.match(r"\d+\.", t[0]): v = _cidr(t[0], t[1]); groups[grp].append(v); addrs.setdefault(v, [v])
            elif len(t) == 1 and "/" in t[0]: groups[grp].append(t[0]); addrs.setdefault(t[0], [t[0]])
    return rules, addrs, groups, svcs

def parse_f5(text):
    """F5 BIG-IP tmsh: AFM rules (security firewall policy / rule-list) when provisioned, plus LTM virtual servers — on a
    BIG-IP a virtual server is what accepts traffic, so each one is an allow rule (source -> destination:port, VLANs as 'from')."""
    rules, addrs, groups, svcs = [], {}, {}, {}
    blocks = re.findall(r"(?ms)^(ltm virtual|security firewall (?:policy|rule-list)) (\S+) \{\n(.*?)^\}", text)
    for kind, name, body in blocks:
        if kind == "ltm virtual":
            g = lambda k: (re.search(rf"(?m)^    {k} (\S+)", body) or [None, None])[1]
            dest, src, mask, proto = g("destination"), g("source"), g("mask"), g("ip-protocol")
            vl = re.search(r"(?ms)^    vlans \{\n(.*?)^    \}", body)
            dip, _, dport = (dest or "any:any").rpartition(":")
            dip = dip.split("%")[0].rsplit("/", 1)[-1] if dip else ANY
            dst = ANY if dip in (str(ipaddress.IPv4Address(0)), "any", "::") else _cidr(dip, mask if mask and mask != "any" else None)
            svc = ANY if dport in ("any", "0") else f"{proto or 'tcp'}/{dport}"
            rules.append({"name": f"virtual {name}", "id": name, "from": [x.strip() for x in vl.group(1).split()] if vl else [ANY], "to": [ANY],
                          "src": [ANY if not src or src.startswith(str(ipaddress.IPv4Address(0))) or src.startswith("::") else src.split("%")[0]], "dst": [dst], "svc": [svc],
                          "app": [ANY], "action": "allow", "enabled": not re.search(r"(?m)^    disabled$", body)})
        else:
            for rn, rb in re.findall(r"(?ms)^ {8}(\S+) \{\n(.*?)^ {8}\}", body):
                act = (re.search(r"(?m)^ {12}action (\S+)", rb) or [None, "accept"])[1]
                adr = lambda side: re.findall(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", (re.search(rf"(?ms)^ {{12}}{side} \{{(.*?)^ {{12}}\}}", rb) or [None, ""])[1]) or [ANY]
                rules.append({"name": f"{name} {rn}", "id": f"{name}:{rn}", "from": [ANY], "to": [ANY], "src": adr("source"), "dst": adr("destination"),
                              "svc": [ANY], "app": [ANY], "action": "allow" if act.startswith("accept") else "deny", "enabled": "status disabled" not in rb})
    return rules, addrs, groups, svcs


def _psvc(proto, ports):
    proto = (proto or "").strip().lower()
    if not proto or proto in ("all", "any", "ip"): return [ANY] if not ports else [f"tcp/{p}" for p in ports]
    return [f"{proto}/{p}" for p in ports] if ports else [proto]

def parse_vyos(text):
    """VyOS `show configuration commands`: firewall ipv4 input/forward/output filter and named chains; address/network/port groups."""
    import shlex
    rules, addrs, groups, svcs, R = [], {}, {}, {}, {}
    for line in text.splitlines():
        if not line.startswith("set firewall "): continue
        try: t = shlex.split(line)
        except ValueError: continue
        if t[2] == "group" and len(t) >= 7 and t[3] in ("address-group", "network-group", "port-group"):
            (svcs if t[3] == "port-group" else groups).setdefault(t[4], []).append(t[6]); continue
        if len(t) < 8 or t[2] != "ipv4": continue
        if t[3] in ("input", "forward", "output") and t[4] == "filter" and t[5] == "rule": chain, num, rest = t[3], t[6], t[7:]
        elif t[3] == "name" and len(t) > 7 and t[5] == "rule": chain, num, rest = t[4], t[6], t[7:]
        else: continue
        r = R.setdefault((chain, num), {"chain": chain, "num": num, "src": [], "dst": [], "dport": [], "proto": "", "action": "", "disabled": False, "iif": []})
        k = rest[0]
        if k == "action" and len(rest) > 1: r["action"] = rest[1]
        elif k == "protocol" and len(rest) > 1: r["proto"] = rest[1]
        elif k == "disable": r["disabled"] = True
        elif k == "inbound-interface" and len(rest) > 2: r["iif"].append(rest[2])
        elif k in ("source", "destination") and len(rest) > 2:
            side = "src" if k == "source" else "dst"
            if rest[1] == "address": r[side].append(rest[2])
            elif rest[1] == "group" and len(rest) > 3:
                if rest[2] == "port-group" and side == "dst": r["dport"].append(rest[3])
                else: r[side].append(rest[3])
            elif rest[1] == "port" and side == "dst": r["dport"] += rest[2].split(",")
    for (chain, num), r in sorted(R.items(), key=lambda kv: (kv[0][0], int(kv[0][1]) if kv[0][1].isdigit() else 0)):
        act = {"accept": "allow", "drop": "deny", "reject": "deny"}.get(r["action"])
        if not act: continue   # jump/return/continue are not terminal decisions
        rules.append({"name": f"{chain} {num}", "id": f"{chain}:{num}", "from": r["iif"] or [chain], "to": [ANY], "src": r["src"] or [ANY],
                      "dst": r["dst"] or [ANY], "svc": _psvc(r["proto"], r["dport"]), "app": [ANY], "action": act, "enabled": not r["disabled"]})
    return rules, addrs, groups, svcs

def parse_routeros(text):
    """MikroTik `/export terse`: /ip firewall filter add ... (accept/fasttrack = allow, drop/reject/tarpit = deny) and address-lists."""
    import shlex
    rules, addrs, groups, svcs = [], {}, {}, {}
    n = 0
    for line in text.splitlines():
        if line.startswith("/ip firewall address-list add "):
            try: kv = dict(x.split("=", 1) for x in shlex.split(line[len("/ip firewall address-list add "):]) if "=" in x)
            except ValueError: continue
            if kv.get("list"): groups.setdefault(kv["list"], []).append(kv.get("address", ""))
            continue
        if not line.startswith("/ip firewall filter add "): continue
        try: kv = dict(x.split("=", 1) for x in shlex.split(line[len("/ip firewall filter add "):]) if "=" in x)
        except ValueError: continue
        act = {"accept": "allow", "fasttrack-connection": "allow", "drop": "deny", "reject": "deny", "tarpit": "deny"}.get(kv.get("action", "accept"))
        if not act: continue
        n += 1
        src = [kv["src-address"]] if kv.get("src-address") else ([kv["src-address-list"]] if kv.get("src-address-list") else [ANY])
        dst = [kv["dst-address"]] if kv.get("dst-address") else ([kv["dst-address-list"]] if kv.get("dst-address-list") else [ANY])
        frm = [kv["chain"] + (":" + kv["in-interface"] if kv.get("in-interface") else "")] if kv.get("chain") else [ANY]
        rules.append({"name": kv.get("comment") or f"{kv.get('chain', 'filter')} #{n}", "id": f"filter:{n}", "from": frm, "to": [kv["out-interface"]] if kv.get("out-interface") else [ANY],
                      "src": src, "dst": dst, "svc": _psvc(kv.get("protocol"), kv["dst-port"].split(",") if kv.get("dst-port") else []),
                      "app": [ANY], "action": act, "enabled": kv.get("disabled") != "yes"})
    return rules, addrs, groups, svcs

def parse_pfsense(text):
    """pfSense config.xml: <filter><rule> (pass = allow, block/reject = deny) and <aliases>. Interface networks (lan, wanip, ...)
    are kept as named built-ins."""
    i = text.find("<pfsense"); root = safe_fromstring(text[i:]) if i >= 0 else safe_fromstring(text)
    rules, addrs, groups, svcs = [], {}, {}, {}
    for al in root.findall("./aliases/alias"):
        nm, typ, vals = (al.findtext("name") or "").strip(), (al.findtext("type") or "").strip(), (al.findtext("address") or "").split()
        if nm: (svcs if typ == "port" else groups)[nm] = vals
    def side(el):
        if el is None or el.find("any") is not None: return ANY
        neg = "!" if el.find("not") is not None else ""
        a = (el.findtext("address") or "").strip()
        if a: return neg + a
        net = (el.findtext("network") or "").strip()
        if net:
            addrs.setdefault(net, [net]); return neg + net
        return ANY
    for n, r in enumerate(root.findall("./filter/rule"), 1):
        act = {"pass": "allow", "block": "deny", "reject": "deny"}.get((r.findtext("type") or "pass").strip())
        if not act: continue
        dst_el = r.find("destination"); port = (dst_el.findtext("port") or "").strip() if dst_el is not None else ""
        proto = (r.findtext("protocol") or "").strip()
        ports = port.split(":") if port and ":" in port else ([port] if port else [])
        svc = _psvc(proto.replace("tcp/udp", "tcp"), ["-".join(ports)] if len(ports) == 2 else ports)
        if proto == "tcp/udp" and port: svc += [f"udp/{'-'.join(ports)}"]
        rid = (r.findtext("tracker") or str(n)).strip()
        rules.append({"name": (r.findtext("descr") or "").strip() or f"rule {n}", "id": f"pf:{rid}", "from": [x for x in (r.findtext("interface") or "any").split(",") if x],
                      "to": [ANY], "src": [side(r.find("source"))], "dst": [side(dst_el)], "svc": svc, "app": [ANY], "action": act,
                      "enabled": r.find("disabled") is None})
    return rules, addrs, groups, svcs

def parse_ftd(text):
    """MMIT FDM export (app/p4/ftd.py): access rules, network objects/groups, port objects."""
    rules, addrs, groups, svcs = [], {}, {}, {}
    kv = {}
    for l in text.splitlines():
        m = re.match(r"^((?:accesspolicy|networks|networkgroups|tcpports|udpports|portgroups)\[\d+\](?:\.rule\[\d+\])?)\.(\S+) = (.*)$", l)
        if m: kv.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
    def lst(d, k): return [v for kk, v in sorted(d.items()) if re.fullmatch(rf"{k}\[\d+\]\.name", kk)] or [ANY]
    for key, d in kv.items():
        if ".rule[" in key:
            act = d.get("ruleAction", "DENY")
            rules.append({"name": d.get("name", key), "id": d.get("ruleId", key), "from": lst(d, "sourceZones"), "to": lst(d, "destinationZones"),
                          "src": lst(d, "sourceNetworks"), "dst": lst(d, "destinationNetworks"), "svc": lst(d, "destinationPorts"), "app": [ANY],
                          "action": "allow" if act in ("PERMIT", "TRUST") else "deny", "enabled": d.get("enabled", "true") != "false"})
        elif key.startswith("networks["):
            addrs[d.get("name", key)] = [d.get("value") or f"addr:{d.get('name')}"]
        elif key.startswith("networkgroups["):
            groups[d.get("name", key)] = [v for kk, v in sorted(d.items()) if re.fullmatch(r"objects\[\d+\]\.name", kk)]
        elif key.startswith(("tcpports[", "udpports[")):
            svcs[d.get("name", key)] = [f"{key[:3]}/{d.get('port')}"]
        elif key.startswith("portgroups["):
            svcs[d.get("name", key)] = [v for kk, v in sorted(d.items()) if re.fullmatch(r"objects\[\d+\]\.name", kk)]
    for b in ("any-ipv4", "any-ipv6"): addrs.setdefault(b, [ANY])
    return rules, addrs, groups, svcs

PARSERS = {"pan-xml": parse_pan_xml, "pan-set": parse_pan_set, "fortigate": parse_fortigate, "csv": parse_csv, "ios": parse_ios, "f5": parse_f5, "ftd": parse_ftd, "vyos": parse_vyos, "routeros": parse_routeros, "pfsense": parse_pfsense}

# ---------- set algebra ----------
def _resolve(vals, addrs, groups, depth=0):
    out = []
    for v in vals:
        if v.lower() in (ANY, "all"): return [ANY]
        if v in groups and depth < 8: out += _resolve(groups[v], addrs, groups, depth + 1)
        elif v in addrs: out += addrs[v]
        else: out.append(v)
    return out

def _net(v):
    try:
        if "-" in v and "/" not in v:
            a, b = v.split("-", 1); return list(ipaddress.summarize_address_range(ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())))
        return [ipaddress.ip_network(v, strict=False)]
    except ValueError: return None

def addr_covers(A, B):
    if ANY in A: return True
    if ANY in B: return False
    an = [n for a in A for n in (_net(a) or [])]
    for b in B:
        bn = _net(b)
        if bn is None:
            if b not in A: return False
        elif not all(any(x.version == y.version and x.subnet_of(y) for y in an) for x in bn): return False
    return True

def _svc(v):
    v = PORTS.get(v.lower(), v)
    m = re.match(r"(tcp|udp|icmp)[/-](\d+)(?:-(\d+))?$", v, re.I)
    return (m.group(1).lower(), int(m.group(2)), int(m.group(3) or m.group(2))) if m else v

def svc_covers(A, B):
    if ANY in A: return True
    if ANY in B: return False
    a = [_svc(x) for x in A]
    for b in map(_svc, B):
        if isinstance(b, tuple):
            if not any(isinstance(x, tuple) and x[0] == b[0] and x[1] <= b[1] and x[2] >= b[2] for x in a): return False
        elif b not in a: return False
    return True

def tok_covers(A, B): return ANY in A or (ANY not in B and set(B) <= set(A))

def analyze(rules, addrs, groups, svcs, stale_days=90):
    R = []
    for i, r in enumerate(rules):
        R.append(dict(r, idx=i, S=_resolve(r["src"], addrs, groups), D=_resolve(r["dst"], addrs, groups),
                      V=_resolve(r["svc"], svcs, {}), allow=r["action"].lower() in ("allow", "accept", "permit")))
    out = []
    def add(r, kind, why, fix): out.append({"rule": r["name"], "idx": r["idx"], "kind": kind, "severity": SEV[kind], "why": why, "fix": fix})
    for r in R:
        if not r["enabled"]: add(r, "disabled", "rule is disabled", "delete"); continue
        if r["allow"]:
            anys = [k for k, f in (("source", r["S"]), ("destination", r["D"]), ("service", r["V"])) if ANY in f]
            if ANY in r["S"] and ANY in r["D"] and (ANY in r["V"] and ANY in r["app"]): add(r, "any-any", "allows any source to any destination on any service/application", "restrict")
            elif len(anys) >= 2 or (ANY in r["V"] and ANY in r["app"] and anys): add(r, "permissive", f"allow rule with 'any' {', '.join(anys) or 'service+application'}", "restrict")
        for p in R[:r["idx"]]:
            if not p["enabled"]: continue
            if (tok_covers(p["from"], r["from"]) and tok_covers(p["to"], r["to"]) and addr_covers(p["S"], r["S"]) and addr_covers(p["D"], r["D"])
                    and svc_covers(p["V"], r["V"]) and tok_covers(p["app"], r["app"])):
                if p["allow"] != r["allow"]: add(r, "shadowed", f"never matches: earlier rule '{p['name']}' (#{p['idx']+1}) covers it with the opposite action ({p['action']})", "delete")
                else: add(r, "redundant", f"fully covered by earlier rule '{p['name']}' (#{p['idx']+1}) with the same action", "delete")
                break
        if "hits" in r and r.get("hits") is not None:
            if int(r["hits"]) == 0: add(r, "unused", "0 hits since counters were last reset", "disable")
            elif r.get("last_hit"):
                try:
                    lh = dt.datetime.fromisoformat(str(r["last_hit"])[:19].replace("T", " "))
                    if (dt.datetime.now() - lh).days > stale_days: add(r, "stale", f"last hit {r['last_hit']} (> {stale_days} days)", "disable")
                except ValueError: pass
    order = ["any-any", "shadowed", "permissive", "redundant", "unused", "stale", "disabled"]
    return sorted(out, key=lambda f: (order.index(f["kind"]), f["idx"]))

def apply_hits(rules, text):
    """CSV with columns name,hits[,last_hit]; also accepts PAN rule-hit-count XML"""
    by = {r["name"]: r for r in rules}; n = 0
    if text.lstrip().startswith("<"):
        for e in safe_fromstring(text[text.find("<"):]).iter("entry"):
            if e.findtext("hit-count") is not None and e.get("name") in by:
                r = by[e.get("name")]; r["hits"] = int(e.findtext("hit-count") or 0); ts = e.findtext("last-hit-timestamp")
                if ts and ts != "0": r["last_hit"] = dt.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")
                n += 1
        return n
    for row in csv.DictReader(io.StringIO(text.lstrip("\ufeff"))):
        row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        nm = row.get("name") or row.get("rule"); r = by.get(nm) or next((x for x in rules if x.get("id") == nm), None)
        if r and row.get("hits", "") != "": r["hits"] = int(float(row["hits"])); r["last_hit"] = row.get("last_hit") or r.get("last_hit"); n += 1
    return n

def live_hits(aid, rules):
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,), one=True); a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not t or t["method"] != "api": raise RuntimeError("live hit counts need an API config-backup target (PAN-OS or FortiGate) on this device")
    cr = netcfg._creds(dict(t)); base = f"https://{t['host'] or a['ip']}:{t['port'] or 443}"; vt = bool(t["verify_tls"])
    if t["vendor"] == "paloalto":
        cmd = "<show><rule-hit-count><vsys><vsys-name><entry name='vsys1'><rule-base><entry name='security'><rules><all/></rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>"
        r = httpx.get(f"{base}/api/", params={"type": "op", "cmd": cmd, "key": cr.get("api_key")}, verify=vt, timeout=60); r.raise_for_status(); return apply_hits(rules, r.text)
    if t["vendor"] == "fortinet":
        r = httpx.get(f"{base}/api/v2/monitor/firewall/policy", headers={"Authorization": f"Bearer {cr.get('api_key')}"}, verify=vt, timeout=60); r.raise_for_status()
        rows = ["name,hits,last_hit"] + [f"{p.get('policyid')},{p.get('hit_count', 0)},{dt.datetime.fromtimestamp(p['last_used']).strftime('%Y-%m-%d %H:%M:%S') if p.get('last_used') else ''}" for p in r.json().get("results", [])]
        return apply_hits(rules, "\n".join(rows))
    raise RuntimeError(f"live hit counts not supported for {t['vendor']}")

def fix_cli(fmt, r, fix):
    n = r["name"]; pid = r.get("id") or n
    if fmt.startswith("pan"):
        return {"delete": f'delete rulebase security rules "{n}"', "disable": f'set rulebase security rules "{n}" disabled yes',
                "restrict": f'# tighten source/destination/service on "{n}"'}[fix]
    if fmt == "fortigate":
        return {"delete": f"config firewall policy\n delete {pid}\nend", "disable": f"config firewall policy\n edit {pid}\n  set status disable\n next\nend",
                "restrict": f"# tighten srcaddr/dstaddr/service on policy {pid}"}[fix]
    return f"{fix} rule '{n}'"

def run(aid, text, fmt, source, who, version_id=None):
    fmt = fmt if fmt in PARSERS else detect_format(text)
    rules, addrs, groups, svcs = PARSERS[fmt](text)
    if not rules: raise ValueError("no security rules found")
    blob = {"rules": rules, "addrs": addrs, "groups": groups, "svcs": svcs}
    return ex("INSERT INTO fw_analyses(asset_id,ts,fmt,source,version_id,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?,?)",
              (aid, now(), fmt, source, version_id, len(rules), json.dumps(blob), json.dumps(analyze(rules, addrs, groups, svcs)), who))

def _reanalyze(fid, blob, hits_source):
    ex("UPDATE fw_analyses SET rules=?, findings=?, hits_source=? WHERE id=?",
       (json.dumps(blob), json.dumps(analyze(blob["rules"], blob["addrs"], blob["groups"], blob["svcs"])), hits_source, fid))

# ---------- routes ----------
@router.get("/fwrules", response_class=HTMLResponse)
def fw_home(request: Request, msg: str = "", u=Depends(user)):
    rows = q("SELECT f.id, f.asset_id, f.ts, f.fmt, f.source, f.nrules, f.findings, f.who, f.change_id, a.name FROM fw_analyses f LEFT JOIN assets a ON a.id=f.asset_id ORDER BY f.id DESC LIMIT 100")
    for r in rows:
        fs = json.loads(r.pop("findings") or "[]"); r["counts"] = {k: sum(1 for f in fs if f["kind"] == k) for k in SEV}
    devs = q("SELECT a.id, a.name, a.type, (SELECT id FROM cfg_versions v WHERE v.asset_id=a.id ORDER BY id DESC LIMIT 1) vid FROM assets a WHERE a.type IN ('Firewall','Router','Switch','Network') ORDER BY a.name")
    rdevs = []
    from . import fwretrieve
    for d in q("SELECT * FROM assets a WHERE a.type IN ('Firewall','Router','Network') OR a.id IN (SELECT asset_id FROM cfg_targets) ORDER BY a.name"):
        av = fwretrieve.availability(d); t = fwretrieve.target(d) or {}
        ready = [x for x in av if x["state"] == "ready"]
        why = "" if ready else ("no saved connection" if not av else "; ".join(f"{x['method']}: {x['why']}" for x in av))
        rdevs.append({"id": d["id"], "name": d["name"], "ip": d["ip"], "vendor": t.get("vendor"), "method": "/".join(x["method"] for x in ready) or t.get("method"),
                      "ok": bool(ready), "why": why, "avail": av, "vendor_label": netcfg.VENDORS.get(t.get("vendor"), t.get("vendor") or "—"),
                      "last": q("SELECT status, ts FROM fw_retrievals WHERE asset_id=? ORDER BY id DESC LIMIT 1", (d["id"],), one=True)})
    rets = q("SELECT r.id, r.ts, r.vendor, r.method, r.status, r.error, r.device_info, r.analysis_id, a.name FROM fw_retrievals r JOIN assets a ON a.id=r.asset_id ORDER BY r.id DESC LIMIT 15")
    return render(request, "fwrules.html", u, rows=rows, devs=devs, rdevs=rdevs, rets=rets, sev=SEV, msg=msg)

@router.post("/fwrules/run")
async def fw_run(u=Depends(user), asset_id: str = Form(""), fmt: str = Form("auto"), use_backup: str = Form(""), file: UploadFile = File(None), text: str = Form("")):
    require(u, *ROLES); aid = int(asset_id) if asset_id.isdigit() else None; vid = None
    if aid is not None:  # device reference must be visible (SCOPE_HOOK) and writable for tenants
        a = q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)
        if not a: raise HTTPException(404, "Device not found")
        if not u.get("is_platform_admin"):
            from . import tenancy; tenancy.owned_write(u, a["org_id"])
    if use_backup and aid:
        v = netcfg.latest(aid)
        if not v: return go("/fwrules", "No config backup for that device yet — pull one under Config backups, or upload the rulebase")
        body, src, vid = v["body"], f"config backup version #{v['id']}", v["id"]
    else:
        body = (await sec.read_upload_limited(file, allow_ext={".xml", ".txt", ".cfg", ".csv", ".conf"})).decode("utf-8", "replace") if file and file.filename else text; src = (file.filename if file and file.filename else "pasted")
    if not body.strip(): return go("/fwrules", "Nothing to analyze")
    try: fid = run(aid, body, fmt, src, u["username"], vid)
    except (ValueError, ET.ParseError) as e: return go("/fwrules", f"Could not parse rulebase: {e}")
    audit(u, f"firewall rule analysis #{fid} ({src})"); return go(f"/fwrules/{fid}", "Analysis complete")

@router.get("/fwrules/{fid}", response_class=HTMLResponse)
def fw_view(request: Request, fid: int, msg: str = "", kind: str = "", u=Depends(user)):
    f = q("SELECT f.*, a.name FROM fw_analyses f LEFT JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    blob = json.loads(f["rules"]); fs = json.loads(f["findings"]); hits = any("hits" in r for r in blob["rules"])
    byidx = {}
    for x in fs: byidx.setdefault(x["idx"], []).append(x)
    for x in fs: x["cli"] = fix_cli(f["fmt"], blob["rules"][x["idx"]], x["fix"])
    return render(request, "fwrules_view.html", u, f=f, rules=blob["rules"], fs=[x for x in fs if not kind or x["kind"] == kind], allfs=fs, byidx=byidx, hits=hits, sev=SEV, kind=kind, msg=msg)

@router.post("/fwrules/{fid}/hits")
async def fw_hits(fid: int, u=Depends(user), file: UploadFile = File(None), text: str = Form(""), live: str = Form("")):
    require(u, *ROLES); f = q("SELECT f.*, a.org_id aorg FROM fw_analyses f LEFT JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        from . import tenancy; tenancy.owned_write(u, f["aorg"])
    blob = json.loads(f["rules"])
    try:
        if live:
            if not f["asset_id"]: return go(f"/fwrules/{fid}", "Live hit counts need a device")
            n = live_hits(f["asset_id"], blob["rules"]); src = "live API"
        else:
            body = (await sec.read_upload_limited(file, allow_ext={".xml", ".txt", ".csv", ".cfg", ".conf"})).decode("utf-8", "replace") if file and file.filename else text; n = apply_hits(blob["rules"], body); src = "uploaded"
    except Exception as e: return go(f"/fwrules/{fid}", f"Hit counts failed: {type(e).__name__}: {str(e)[:200]}")
    _reanalyze(fid, blob, f"{src} {now()}"); audit(u, f"hit counts ({src}) applied to analysis #{fid}: {n} rules")
    return go(f"/fwrules/{fid}", f"Hit counts applied to {n} rules")

@router.post("/fwrules/{fid}/change")
async def fw_change(request: Request, fid: int, u=Depends(user)):
    require(u, *ROLES); form = await request.form(); sel = {int(x) for x in form.getlist("sel") if str(x).isdigit()}
    f = q("SELECT f.*, a.name, a.org_id aorg FROM fw_analyses f LEFT JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        from . import tenancy; tenancy.owned_write(u, f["aorg"])
    blob = json.loads(f["rules"]); fs = [x for i, x in enumerate(json.loads(f["findings"])) if i in sel]
    if not fs: return go(f"/fwrules/{fid}", "Select at least one recommendation")
    lines = [f"- [{x['severity']}] {x['kind']}: rule '{x['rule']}' — {x['why']} → {x['fix']}" for x in fs]
    cli = "\n".join(dict.fromkeys(fix_cli(f["fmt"], blob["rules"][x["idx"]], x["fix"]) for x in fs))
    from ..main import _add_approvals
    dev = f["name"] or "firewall"
    desc = (f"From rule analysis #{fid} ({f['source']}, {f['ts']}):\n" + "\n".join(lines) + f"\n\nProposed commands (review before applying):\n{cli}"
            "\n\nVerification: re-pull the config, re-run the rule analyzer, and confirm these items are gone and monitored services still pass.")
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (f"Firewall rule cleanup on {dev} ({len(fs)} items)", desc, "Normal", "High" if any(x["kind"] in ("any-any", "permissive") for x in fs) else "Medium",
              u["username"], "Draft", "Restore the pre-change config backup (Config backups -> this device -> approved baseline).", f["aorg"]))
    if f["asset_id"]: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", f["asset_id"], dev))
    _add_approvals(cid, "Network"); ex("UPDATE fw_analyses SET change_id=? WHERE id=?", (cid, fid))
    audit(u, f"firewall analysis #{fid} -> cleanup change #{cid} ({len(fs)} items)"); return go(f"/changes/{cid}", f"Cleanup change #{cid} drafted with {len(fs)} items")


# ── Pillar 137: Firewall Rulebase Analysis & Risk Hygiene Auditor ─────────────

def audit_fw_rulebase_analysis(*, top_n: int = 25) -> dict:
    """Audit fw_analyses for rulebase snapshots with high/critical findings, zero-rule empty parses, and missing hit-count telemetry."""
    import json as _json
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, asset_id, fmt, nrules, findings, hits_source FROM fw_analyses ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    empty_parses = [r for r in rows if int(r.get("nrules") or 0) <= 0]
    no_hits = [r for r in rows if not (r.get("hits_source") or "").strip()]
    high_risk = []
    for r in rows:
        try:
            f_list = _json.loads(r.get("findings") or "[]")
            if isinstance(f_list, list) and any((x.get("severity") or "").lower() in ("critical", "high") for x in f_list if isinstance(x, dict)):
                high_risk.append(r)
        except Exception:
            pass
    findings = []
    for r in high_risk[:top_n]:
        findings.append({
            "severity": "high",
            "category": "fw_rulebase_high_risk_findings",
            "analysis_id": r.get("id"),
            "detail": f"Firewall rulebase analysis #{r.get('id')} (asset #{r.get('asset_id')}, {r.get('fmt')}) contains high/critical findings.",
        })
    for r in empty_parses[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "fw_rulebase_empty_parse",
            "analysis_id": r.get("id"),
            "detail": f"Firewall rulebase analysis #{r.get('id')} (asset #{r.get('asset_id')}) parsed zero rules.",
        })
    for r in no_hits[:top_n]:
        findings.append({
            "severity": "low",
            "category": "fw_rulebase_missing_hit_counts",
            "analysis_id": r.get("id"),
            "detail": f"Firewall rulebase analysis #{r.get('id')} (asset #{r.get('asset_id')}) has no hit-count telemetry attached.",
        })
    score = 100
    score -= min(45, len(high_risk) * 15)
    score -= min(30, len(empty_parses) * 15)
    score -= min(25, len(no_hits) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.fw_rulebase_analysis.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_analyses": len(rows),
            "high_risk_analyses": len(high_risk),
            "empty_parse_analyses": len(empty_parses),
            "missing_hit_counts": len(no_hits),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/fw-rulebase-analysis-audit")
def api_fw_rulebase_analysis_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_fw_rulebase_analysis(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Firewall Rulebase Analysis & Risk Hygiene ({data['grade']} / {data['score']})",
            f"- Analyses: {sm['total_analyses']} | High-Risk: {sm['high_risk_analyses']} | Empty Parses: {sm['empty_parse_analyses']} | Missing Hit-Counts: {sm['missing_hit_counts']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
