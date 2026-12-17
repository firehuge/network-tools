"""B-64 Cisco IOS-XE RTR rules (12 Router RTR; the 9 Switch RTR rows share these ids and code) on the running-config indentation tree."""
from __future__ import annotations
import ipaddress, re
from .cfgevidence import rule, R, show

EXT_RX = re.compile(r"untrust|outside|internet|external|wan|isp|uplink", re.I)
PIM_RX = r"ip pim (sparse|dense|sparse-dense)-mode"

def _walk(n):
    for k in n.kids:
        yield k; yield from _walk(k)

def _ifaces(t):
    return sorted(t.find(r"interface \S+"), key=lambda n: n.text.lower())

def _ifname(n): return n.text.split(None, 1)[1]

def _acls(t):
    """{name: [(entry text without sequence number, line)]} for named and numbered ACLs."""
    out = {}
    for n in t.find(r"ip(v6)? access-list (standard |extended |role-based )?\S+"):
        out[n.text.split()[-1]] = [(re.sub(r"^\d+\s+", "", k.text), k.line) for k in n.kids if not k.text.startswith("remark")]
    for n in t.find(r"access-list \d+ (permit|deny) "):
        p = n.text.split(None, 2); out.setdefault(p[1], []).append((p[2], n.line))
    return out

def _addr(tok, i):
    """(network or None, next index) for an ACL address spec at tok[i]."""
    if i >= len(tok): return None, i
    if tok[i] == "any": return ipaddress.ip_network("0.0.0.0/0"), i + 1
    if tok[i] == "host" and i + 1 < len(tok): return ipaddress.ip_network(tok[i + 1] + "/32"), i + 2
    if tok[i] in ("object-group", "addrgroup") and i + 1 < len(tok): return None, i + 2
    try:
        if i + 1 < len(tok) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tok[i + 1]): return ipaddress.ip_network(f"{tok[i]}/{tok[i + 1]}", strict=False), i + 2
        return ipaddress.ip_network(tok[i] if "/" in tok[i] else tok[i] + "/32", strict=False), i + 1
    except ValueError: return None, i + 1

def _entry_addrs(entry, standard):
    tok = entry.split()
    if not tok or tok[0] not in ("permit", "deny"): return None, None
    if standard: return _addr(tok, 1)[0], None
    src, j = _addr(tok, 2)
    if j < len(tok) and tok[j] in ("eq", "gt", "lt", "neq", "range"): j += 3 if tok[j] == "range" else 2
    return src, _addr(tok, j)[0]

def _is_standard(t, name):
    n = t.first(r"ip access-list standard " + re.escape(name) + r"$")
    return bool(n) or (name.isdigit() and (int(name) < 100 or 1300 <= int(name) < 2000))

def _nets(vals):
    out = []
    for v in vals or []:
        try: out.append(ipaddress.ip_network(v, strict=False))
        except ValueError: pass
    return out

def _within(net, allowed): return net is not None and any(net.version == a.version and net.subnet_of(a) for a in allowed)

def _ext(c):
    t = c.doc.tree; names = c.lst("external_interfaces")
    if names is not None: return [n for n in _ifaces(t) if _ifname(n) in names]
    return [n for n in _ifaces(t) if n.first(r"ip nat outside") or any(EXT_RX.search(k.text) for k in n.find(r"description "))]

def _in_acl(n):
    a = n.first(r"ip access-group \S+ in"); return (a.text.split()[2], a.line) if a else (None, n.line)

def _permit_any_any(e): return bool(re.match(r"permit (ip )?any( any)?(\s+log)?$", e))

@rule("CISC-RT-000120", "ios")
def copp(c):
    t = c.doc.tree; cp = t.first(r"control-plane$")
    sp = cp.first(r"service-policy input \S+") if cp else None
    if not sp: return R("fail", "no service-policy input on control-plane (CoPP)", [], [cp.line] if cp else [])
    name = sp.text.split()[2]; pm = t.first(r"policy-map " + re.escape(name) + r"$")
    pol = [k for k in _walk(pm) if k.text.startswith("police")] if pm else []
    return R("pass" if pol else "fail", f"control-plane policy {name} polices {len(pol)} class(es)" if pol else f"policy-map {name} is missing or has no police action",
             [name], [sp.line] + ([pm.line] if pm else []) + [k.line for k in pol[:6]])

@rule("CISC-RT-000240", "ios")
def ext_inbound(c):
    acls = _acls(c.doc.tree); ext = _ext(c); bad, found, lines = [], [], []
    if not ext: return R("review", "no external interface identified (set the external_interfaces list)")
    for n in ext:
        name, ln = _in_acl(n); found.append(f"{_ifname(n)}: {name or 'none'}"); lines += [n.line, ln]
        if not name or name not in acls: bad.append(f"{_ifname(n)} has no inbound ACL"); continue
        last = [e for e in acls[name] if e[0].startswith(("permit", "deny"))][-1:]
        if last and _permit_any_any(last[0][0]): bad.append(f"{name} ends in '{last[0][0]}'"); lines.append(last[0][1])
        elif last: lines.append(last[0][1])
    return R("fail" if bad else "pass", "; ".join(bad) if bad else "every external interface filters inbound and the ACL ends in deny (explicit or implicit)", found, lines)

@rule("CISC-RT-000260", "ios")
def ext_flows(c):
    acls = _acls(c.doc.tree); ext = _ext(c); permits = {}
    if not ext: return R("review", "no external interface identified (set the external_interfaces list)")
    for n in ext:
        name, _ = _in_acl(n)
        for e, ln in acls.get(name or "", []):
            if e.startswith("permit"): permits.setdefault(e, ln)
    ok = c.lst("authorized_flows")
    if not permits: return R("pass", "external inbound ACLs permit nothing", [], [])
    if ok is None: return R("review", f"set the authorized_flows list; inbound permits: {show(permits)}", sorted(permits), permits.values())
    bad = [e for e in sorted(permits) if e not in ok]
    return R("fail" if bad else "pass", f"not authorized: {show(bad)}" if bad else "every inbound permit is an authorized flow", sorted(permits), [permits[e] for e in (bad or permits)])

@rule("CISC-RT-000400", "ios")
def mgmt_protected(c):
    t = c.doc.tree; got = []
    for n in _ifaces(t):
        v = n.first(r"(ip )?vrf forwarding \S+")
        if v and re.search(r"mgmt|mgmtvrf|oob|manage", v.text.split()[-1], re.I): got.append((f"{_ifname(n)} in VRF {v.text.split()[-1]}", v.line))
        tp = n.first(r"tunnel protection ipsec ")
        if tp: got.append((f"{_ifname(n)} IPsec tunnel", tp.line))
        cm = n.first(r"crypto map \S+")
        if cm: got.append((f"{_ifname(n)} crypto map {cm.text.split()[-1]}", cm.line))
    return R("pass" if got else "fail", f"management traffic separated/protected: {show(g for g, _ in got)}" if got else "no management VRF, IPsec tunnel or crypto map carries management traffic",
             [g for g, _ in got], [n for _, n in got])

@rule("CISC-RT-000410", "ios")
def vty_noc(c):
    t = c.doc.tree; acls = _acls(t); vty = t.find(r"line vty "); srcs, lines, probs = {}, [], []
    for v in vty:
        ac = v.first(r"access-class \S+ in")
        if not ac: probs.append(f"'{v.text}' has no access-class"); lines.append(v.line); continue
        name = ac.text.split()[1]; lines.append(ac.line); std = _is_standard(t, name)
        for e, ln in acls.get(name, []):
            if e.startswith("permit"):
                s, _ = _entry_addrs(e, std); srcs[str(s) if s else e] = (s, ln)
    if not vty: return R("fail", "no line vty configuration")
    if probs: return R("fail", "; ".join(probs), sorted(srcs), lines)
    anyp = [k for k, (s, _) in srcs.items() if s is not None and s.prefixlen == 0]
    if anyp: return R("fail", "management ACL permits any source", sorted(srcs), lines + [srcs[k][1] for k in anyp])
    noc = c.lst("noc_prefixes")
    if noc is None: return R("review", f"set the noc_prefixes list; management sources: {show(srcs)}", sorted(srcs), lines + [ln for _, ln in srcs.values()])
    allowed = _nets(noc); bad = [k for k, (s, _) in srcs.items() if not _within(s, allowed)]
    return R("fail" if bad else "pass", f"sources outside the NOC prefixes: {show(bad)}" if bad else "management access only from NOC prefixes", sorted(srcs), lines + [srcs[k][1] for k in (bad or srcs)])

def _bgp(t):
    """(local_as, {neighbor: {"as", "line", "pw", "pwline", "in": [(kind, name, line)], "group"}})"""
    b = t.first(r"router bgp \d+")
    if not b: return None, {}
    nb = {}
    for k in _walk(b):
        p = k.text.split()
        if len(p) < 3 or p[0] != "neighbor": continue
        x = nb.setdefault(p[1], {"as": None, "line": k.line, "pw": None, "pwline": 0, "in": [], "group": None})
        if p[2] == "remote-as": x["as"], x["line"] = p[3] if len(p) > 3 else None, k.line
        elif p[2] == "peer-group" and len(p) > 3: x["group"] = p[3]
        elif p[2] == "password": x["pw"], x["pwline"] = p[-1], k.line
        elif p[2] in ("prefix-list", "route-map", "distribute-list", "filter-list") and p[-1] == "in": x["in"].append((p[2], p[3], k.line))
    for x in nb.values():
        g = nb.get(x["group"] or "")
        if g:
            x["as"] = x["as"] or g["as"]; x["pw"] = x["pw"] or g["pw"]; x["pwline"] = x["pwline"] or g["pwline"]; x["in"] = x["in"] or g["in"]
    return b.text.split()[2], {k: v for k, v in nb.items() if v["as"]}

@rule("CISC-RT-000510", "ios")
def ebgp_inbound(c):
    t = c.doc.tree; las, nb = _bgp(t)
    ebgp = {k: v for k, v in sorted(nb.items()) if v["as"] != las}
    if not ebgp: return R("na", "no eBGP neighbors")
    nofilt = [k for k, v in ebgp.items() if not v["in"]]
    lines = [v["line"] for v in ebgp.values()] + [ln for v in ebgp.values() for _, _, ln in v["in"]]
    if nofilt: return R("fail", "eBGP neighbors without an inbound prefix filter: " + show(nofilt), nofilt, lines)
    pls = set()
    for v in ebgp.values():
        for kind, name, _ in v["in"]:
            if kind == "prefix-list": pls.add(name)
            if kind == "route-map":
                for rm in t.find(r"route-map " + re.escape(name) + r" "):
                    for m in rm.find(r"match ip address prefix-list "): pls.update(m.text.split()[4:]); lines.append(m.line)
    pre = {}
    for n in t.find(r"ip prefix-list \S+ (seq \d+ )?permit "):
        p = n.text.split()
        if p[2] in pls: pre[p[p.index("permit") + 1]] = n.line
    alloc = c.lst("allocated_prefixes")
    if alloc is None: return R("review", f"set the allocated_prefixes list; accepted prefixes: {show(pre)}", sorted(pre), lines + list(pre.values()))
    allowed = _nets(alloc); bad = [p for p in sorted(pre) if not _within(_nets([p])[0] if _nets([p]) else None, allowed)]
    return R("fail" if bad else "pass", f"accepts prefixes outside the allocation: {show(bad)}" if bad else f"inbound filters accept only allocated prefixes: {show(pre)}", sorted(pre), lines + [pre[p] for p in (bad or pre)])

@rule("CISC-RT-000690", "ios")
def split_horizon(c):
    t = c.doc.tree; blocks = t.find(r"(l2vpn vfi context|bridge-domain) \S+") + [k for l2 in t.find(r"l2vpn$") for k in l2.find(r"(vfi|bridge-domain) ")]
    if not blocks: return R("na", "no VPLS VFI or bridge-domain")
    bad = [k for b in blocks for k in [b] + list(_walk(b)) if "no-split-horizon" in k.text]
    return R("fail" if bad else "pass", f"split horizon disabled: {show(k.text for k in bad)}" if bad else "split horizon kept on every VFI/bridge-domain member",
             [b.text for b in blocks], [k.line for k in bad] or [b.line for b in blocks])

def _pim(t): return [(n, n.first(PIM_RX)) for n in _ifaces(t) if n.first(PIM_RX)]

@rule("CISC-RT-000790", "ios")
def pim_ifaces(c):
    pim = _pim(c.doc.tree); names = [_ifname(n) for n, _ in pim]
    if not pim: return R("na", "PIM is not enabled on any interface")
    ok = c.lst("multicast_interfaces")
    if ok is None: return R("review", f"set the multicast_interfaces list; PIM interfaces: {show(names)}", names, [p.line for _, p in pim])
    bad = [_ifname(n) for n, _ in pim if _ifname(n) not in ok]
    return R("fail" if bad else "pass", f"PIM on interfaces not in the list: {show(bad)}" if bad else "PIM only on listed interfaces", names, [p.line for n, p in pim if _ifname(n) in (bad or names)])

@rule("CISC-RT-000860", "ios")
def igmp_filter(c):
    pim = _pim(c.doc.tree)
    if not pim: return R("na", "PIM is not enabled on any interface")
    bad = [(n, p) for n, p in pim if not n.first(r"(ip igmp|ipv6 mld) access-group \S+")]
    got = [(n, n.first(r"(ip igmp|ipv6 mld) access-group \S+")) for n, _ in pim]
    return R("fail" if bad else "pass", f"no IGMP/MLD join filter on: {show(_ifname(n) for n, _ in bad)}" if bad else "every PIM interface filters IGMP/MLD joins",
             [f"{_ifname(n)}: {g.text.split()[-1] if g else 'none'}" for n, g in got], [p.line for _, p in bad] or [g.line for _, g in got if g])

@rule("CISC-RT-000870", "ios")
def igmp_groups(c):
    t = c.doc.tree; acls = _acls(t); groups, lines = {}, []
    for n in _ifaces(t):
        g = n.first(r"ip igmp access-group \S+")
        if not g: continue
        name = g.text.split()[3]; lines.append(g.line); std = _is_standard(t, name)
        for e, ln in acls.get(name, []):
            if e.startswith("permit"):
                s, d = _entry_addrs(e, std); grp = s if std else d; groups[str(grp) if grp else e] = (grp, ln)
    if not lines: return R("na", "no IGMP access-group filters")
    ok = c.lst("authorized_groups")
    anyg = [k for k, (g, _) in groups.items() if g is not None and g.prefixlen == 0]
    if anyg: return R("fail", "IGMP filter permits any group", sorted(groups), lines + [groups[k][1] for k in anyg])
    if ok is None: return R("review", f"set the authorized_groups list; permitted groups: {show(groups)}", sorted(groups), lines + [ln for _, ln in groups.values()])
    allowed = _nets(ok); bad = [k for k, (g, _) in groups.items() if not _within(g, allowed)]
    return R("fail" if bad else "pass", f"groups not authorized: {show(bad)}" if bad else "IGMP filters permit only authorized groups", sorted(groups), lines + [groups[k][1] for k in (bad or groups)])

@rule("CISC-RT-000890", "ios")
def spt_infinity(c):
    t = c.doc.tree; mr = t.first(r"ip multicast-routing")
    if not mr: return R("na", "multicast routing is off")
    s = t.first(r"ip pim (vrf \S+ )?spt-threshold infinity")
    return R("pass" if s else "fail", "ip pim spt-threshold infinity is set" if s else "multicast routing on without ip pim spt-threshold infinity", [s.text if s else "none"], [mr.line] + ([s.line] if s else []))

@rule("CISC-RT-000480", "ios")
def bgp_keys(c):
    _las, nb = _bgp(c.doc.tree)
    if not nb: return R("na", "no BGP neighbors")
    lines = [v["pwline"] or v["line"] for v in nb.values()]
    miss = [k for k, v in sorted(nb.items()) if not v["pw"]]
    found = [f"{k} AS{v['as']}: {v['pw'] or 'no password'}" for k, v in sorted(nb.items())]
    if miss: return R("fail", "BGP neighbors without a password: " + show(miss), found, lines)
    if any(not re.match(r"<redacted:[0-9a-f]+>$", v["pw"]) for v in nb.values()): return R("review", "every neighbor has a password; key fingerprints are unavailable (no redaction key), so distinctness per AS cannot be checked", found, lines)
    by = {}
    for k, v in nb.items(): by.setdefault(v["pw"], set()).add(v["as"])
    shared = sorted(fp for fp, ases in by.items() if len(ases) > 1)
    return R("fail" if shared else "pass", f"the same key is used for different autonomous systems ({show(shared)})" if shared else "every neighbor has a password; keys differ per autonomous system", found, lines)
