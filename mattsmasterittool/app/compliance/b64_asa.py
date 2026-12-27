"""B-64 Cisco ASA rules (11: Firewall 7, NDM 1, VPN 3) on the running-config indentation tree."""
from __future__ import annotations
import ipaddress
import re
from .cfgevidence import rule, R, show

EXT_RX = re.compile(r"untrust|outside|internet|external|wan|isp", re.I)
MGMT_PORTS = {"22", "23", "161", "162", "514", "3389", "ssh", "telnet", "snmp", "snmptrap", "syslog"}

def _ifs(t):
    """[{name (nameif), iface, level, mgmt_only, line}] for interfaces that have a nameif."""
    out = []
    for n in t.find(r"interface \S+"):
        ni = n.first(r"nameif \S+")
        if not ni: continue
        lv = n.first(r"security-level \d+")
        out.append({"name": ni.text.split()[1], "iface": n.text.split()[1], "level": int(lv.text.split()[1]) if lv else None, "mgmt_only": bool(n.first(r"management-only$")), "line": ni.line})
    return sorted(out, key=lambda x: x["name"].lower())

def _ext(c):
    t = c.doc.tree; names = c.lst("external_interfaces"); ifs = _ifs(t)
    if names is not None: return [i for i in ifs if i["name"] in names or i["iface"] in names]
    return [i for i in ifs if EXT_RX.search(i["name"]) or i["level"] == 0]

def _groups(t):
    """{(nameif, dir): (acl, line)} from access-group lines."""
    out = {}
    for n in t.find(r"access-group \S+ (in|out) interface \S+"):
        p = n.text.split(); out[(p[4], p[2])] = (p[1], n.line)
    return out

def _acl(t, name):
    return [(n.text.split(None, 3)[3] if n.text.split()[2] == "extended" else n.text.split(None, 2)[2], n.line)
            for n in t.find(r"access-list " + re.escape(name) + r" (extended )?(permit|deny) ")]

def _spec(tok, i):
    if i >= len(tok): return i
    if tok[i] in ("any", "any4", "any6"): return i + 1
    if tok[i] in ("host", "object", "object-group", "interface"): return i + 2
    return i + 2 if i + 1 < len(tok) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tok[i + 1]) else i + 1

def _service(entry):
    """'tcp/https', 'udp/domain', 'ip', 'object-group NAME' for an ACL entry (permit|deny ...)."""
    tok = entry.split()
    if tok[1] in ("object", "object-group"): return f"{tok[1]} {tok[2]}"
    proto = tok[1]; j = _spec(tok, _spec(tok, 2))
    if j < len(tok) and tok[j] == "eq" and j + 1 < len(tok): return f"{proto}/{tok[j + 1]}"
    if j < len(tok) and tok[j] == "range" and j + 2 < len(tok): return f"{proto}/{tok[j + 1]}-{tok[j + 2]}"
    if j < len(tok) and tok[j] == "object-group" and j + 1 < len(tok): return f"{proto}/object-group {tok[j + 1]}"
    return proto

def _svc_rule(c, which, key, label):
    t = c.doc.tree; g = _groups(t); ext = {i["name"] for i in _ext(c)}; svc, lines, bound = {}, [], []
    for (ifn, d), (acl, ln) in sorted(g.items()):
        if (which == "in" and ifn in ext and d == "in") or (which == "egress" and ((ifn in ext and d == "out") or (ifn not in ext and d == "in"))):
            bound.append(f"{acl} {d} {ifn}"); lines.append(ln)
            for e, eln in _acl(t, acl):
                if e.startswith("permit"): svc.setdefault(_service(e), eln)
    if not bound: return R("fail", f"no {label} ACL is applied")
    ok = c.lst(key)
    if ok is None: return R("review", f"set the {key} list; {label} services permitted: {show(svc)}", sorted(svc), lines + list(svc.values()))
    bad = [s for s in sorted(svc) if s not in ok]
    return R("fail" if bad else "pass", f"not approved: {show(bad)}" if bad else f"{label} ACLs permit only approved services: {show(svc)}", sorted(svc), lines + [svc[s] for s in (bad or svc)])

@rule("CASA-FW-000010", "asa")
def egress(c): return _svc_rule(c, "egress", "authorized_egress_services", "egress")

@rule("CASA-FW-000170", "asa")
def inbound(c): return _svc_rule(c, "in", "approved_inbound_services", "inbound (external)")

@rule("CASA-FW-000220", "asa")
def scanning(c):
    t = c.doc.tree; s = t.first(r"threat-detection scanning-threat"); off = t.first(r"no threat-detection scanning-threat")
    ok = bool(s) and not off
    return R("pass" if ok else "fail", "threat-detection scanning-threat is enabled" if ok else "threat-detection scanning-threat is not enabled", [s.text if s else "none"], [x.line for x in (s, off) if x])

@rule("CASA-FW-000240", "asa")
def inside_acls(c):
    t = c.doc.tree; g = _groups(t); ext = {i["name"] for i in _ext(c)}
    inner = [i for i in _ifs(t) if i["name"] not in ext and not i["mgmt_only"]]
    if t.first(r"access-group \S+ global"): pass
    miss = [i for i in inner if (i["name"], "in") not in g]
    found = [f"{i['name']}: {g.get((i['name'], 'in'), ('none',))[0]}" for i in inner]
    return R("fail" if miss else "pass", f"internal interfaces without an inbound ACL: {show(i['name'] for i in miss)}" if miss else "every internal interface has an inbound ACL",
             found, [i["line"] for i in miss] or [g[(i["name"], "in")][1] for i in inner])

@rule("CASA-FW-000250", "asa")
def mgmt_from_outside(c):
    t = c.doc.tree; g = _groups(t); ext = {i["name"] for i in _ext(c)}; bad, lines = [], []
    for (ifn, d), (acl, ln) in sorted(g.items()):
        if ifn not in ext or d != "in": continue
        lines.append(ln)
        for e, eln in _acl(t, acl):
            if not e.startswith("permit"): continue
            s = _service(e); port = s.split("/", 1)[1] if "/" in s else None
            if s == "ip" or port in MGMT_PORTS: bad.append((f"{acl}: {e}", eln))
    for n in t.find(r"(ssh|telnet|http) \d+\.\d+\.\d+\.\d+ \d+\.\d+\.\d+\.\d+ \S+$"):
        p = n.text.split()
        if p[3] in ext and p[2] == str(ipaddress.IPv4Address(0)): bad.append((n.text, n.line))
    if not ext: return R("review", "no external interface identified (set the external_interfaces list)")
    return R("fail" if bad else "pass", f"management traffic allowed from outside: {show(b for b, _ in bad)}" if bad else "no management ports are permitted from the external side",
             [b for b, _ in bad], lines + [n for _, n in bad])

@rule("CASA-FW-000260", "asa")
def mgmt_encrypted(c):
    t = c.doc.tree; ifs = {i["name"]: i for i in _ifs(t)}; hosts = []
    for n in t.find(r"logging host \S+ \S+"): hosts.append((n.text.split()[3], n.text.split()[2], n.line))
    for n in t.find(r"snmp-server host \S+ \S+"): hosts.append((n.text.split()[3], n.text.split()[2], n.line))
    for n in t.find(r"ntp server \S+"):
        p = n.text.split(); hosts.append((p[2], p[p.index("source") + 1] if "source" in p and p.index("source") + 1 < len(p) else "?", n.line))
    for n in t.find(r"aaa-server \S+ \(\S+\) host \S+"):
        p = n.text.split(); hosts.append((p[4], p[2].strip("()"), n.line))
    if not hosts: return R("na", "no syslog, SNMP, NTP or AAA hosts configured")
    cmap = t.find(r"crypto map \S+ interface \S+")
    bad = [(h, i, ln) for h, i, ln in hosts if not (ifs.get(i, {}).get("mgmt_only")) and not cmap]
    found = [f"{h} via {i}" for h, i, _ in sorted(hosts)]
    return R("fail" if bad else "pass", f"management hosts reached in clear over a data interface: {show(f'{h} via {i}' for h, i, _ in bad)}" if bad else
             "management hosts are on a management-only interface or behind a crypto map", found, [ln for *_, ln in (bad or hosts)] + [n.line for n in cmap])

@rule("CASA-FW-000290", "asa")
def anti_spoof(c):
    t = c.doc.tree; ext = _ext(c)
    if not ext: return R("review", "no external interface identified (set the external_interfaces list)")
    rp = {n.text.split()[-1]: n.line for n in t.find(r"ip verify reverse-path interface \S+")}
    miss = [i["name"] for i in ext if i["name"] not in rp]
    return R("fail" if miss else "pass", f"no reverse-path check on: {show(miss)}" if miss else "ip verify reverse-path on every external interface",
             sorted(rp), [i["line"] for i in ext if i["name"] in miss] or list(rp.values()))

@rule("CASA-ND-000690", "asa")
def idle(c):
    t = c.doc.tree; mx = c.num("asa_f5_idle_max_min", 5); probs, found, lines = [], [], []
    def val(rx, default, label, required=True):
        n = t.first(rx); v = int(n.text.split()[-1]) if n else default
        found.append({"scope": label, "value": v}); lines.append(n.line if n else 0)
        if v is None or v == 0 or v > mx: probs.append(f"{label}={v if v is not None else 'unset'}")
    val(r"ssh timeout \d+", 5, "ssh timeout")
    val(r"console timeout \d+", 0, "console timeout")
    if t.first(r"http server enable"): val(r"http server idle-timeout \d+", 20, "http server idle-timeout")
    return R("fail" if probs else "pass", f"over {mx} min or unset: {show(probs)}" if probs else f"management sessions time out within {mx} min", found, lines)

@rule("CASA-VN-000340", "asa")
def suites(c):
    t = c.doc.tree; algs = {}
    for p in t.find(r"crypto ikev[12] policy \d+"):
        for k in p.find(r"(encryption|integrity|group|prf|hash) "):
            for v in k.text.split()[1:]: algs.setdefault(f"group {v}" if k.text.startswith("group") else v, k.line)
    for p in t.find(r"crypto ipsec ikev[12] ipsec-proposal \S+|crypto ipsec ikev1 transform-set \S+"):
        for k in p.find(r"protocol esp (encryption|integrity) "):
            for v in k.text.split()[3:]: algs.setdefault(v, k.line)
        if p.text.startswith("crypto ipsec ikev1 transform-set"):
            for v in p.text.split()[4:]: algs.setdefault(v, p.line)
    if not algs: return R("na", "no IKE/IPsec policies configured")
    ok = c.lst("approved_suites")
    if ok is None: return R("review", f"set the approved_suites list; algorithms in use: {show(algs)}", sorted(algs), algs.values())
    bad = [a for a in sorted(algs) if a not in ok]
    return R("fail" if bad else "pass", f"not approved: {show(bad)}" if bad else f"only approved algorithms: {show(algs)}", sorted(algs), [algs[a] for a in (bad or algs)])

@rule("CASA-VN-000700", "asa")
def split_tunnel(c):
    t = c.doc.tree; gp = t.find(r"group-policy \S+ attributes")
    if not gp: return R("na", "no group-policy attributes")
    bad, found, lines = [], [], []
    for g in gp:
        s = g.first(r"split-tunnel-policy \S+"); v = s.text.split()[1] if s else "tunnelall (default)"
        found.append(f"{g.text.split()[1]}: {v}"); lines.append(s.line if s else g.line)
        if s and v != "tunnelall": bad.append(g.text.split()[1])
    return R("fail" if bad else "pass", f"split tunneling allowed in: {show(bad)}" if bad else "every group-policy tunnels all traffic", found, lines)

@rule("CASA-VN-000130", "asa")
def revocation(c):
    t = c.doc.tree; tps = [n for n in t.find(r"crypto ca trustpoint \S+") if not n.text.split()[3].startswith("_SmartCallHome") and not n.first(r"enrollment self")]
    if not tps: return R("na", "no CA trustpoints for peer certificates")
    bad, found, lines = [], [], []
    for n in tps:
        r = n.first(r"revocation-check "); v = r.text.split(None, 1)[1] if r else "none (default)"
        found.append(f"{n.text.split()[3]}: {v}"); lines.append(r.line if r else n.line)
        if not r or v.split()[0] == "none": bad.append(n.text.split()[3])
    return R("fail" if bad else "pass", f"no revocation check on: {show(bad)}" if bad else "every trustpoint checks revocation (CRL/OCSP)", found, lines)
