"""B-64 Junos SRX firewall rules: ALG (7 of the 8 rows; JUSX-AG-000127, fail-secure behaviour on platform failure, is not a configuration fact and stays human-only)
and VPN (4). Same flattened statements as the NDM rules (curly-brace or display-set). Policy order is the order in the file; Junos denies by default."""
from __future__ import annotations
import re
from .cfgevidence import rule, R, show
from .b64_junos import _syslog_hosts, mgmt_services

EXT_RX = re.compile(r"untrust|outside|internet|external|wan", re.I)

def _zones(d):
    """{zone: {"ifs": {iface: line}, "screen": [(name, line)], "svc": [(service, line)], "line": n}}"""
    z = {}
    for s, n in d.st(r"security zones security-zone \S+"):
        p = s.split(); e = z.setdefault(p[3], {"ifs": {}, "screen": [], "svc": [], "line": n})
        rest = p[4:]
        if rest[:1] == ["interfaces"] and len(rest) > 1:
            e["ifs"].setdefault(rest[1], n)
            if "system-services" in rest: e["svc"].append((rest[rest.index("system-services") + 1], n))
        elif rest[:1] == ["screen"] and len(rest) > 1: e["screen"].append((rest[1], n))
        elif "system-services" in rest: e["svc"].append((rest[rest.index("system-services") + 1], n))
    return z

def _policies(d):
    """Ordered [{pair, name, src, dst, app, action, tunnel, idp, line}] for zone-pair and global policies."""
    out = {}; order = []
    for s, n in d.st(r"security policies (from-zone \S+ to-zone \S+ |global )?policy \S+"):
        p = s.split()
        if p[2] == "global": pair, name, rest = ("global", "global"), p[4], p[5:]
        else: pair, name, rest = (p[3], p[5]), p[7], p[8:]
        key = (pair, name)
        if key not in out: out[key] = dict(pair=pair, name=name, src=[], dst=[], app=[], action="", tunnel=False, idp=False, line=n); order.append(key)
        e = out[key]
        if rest[:2] == ["match", "source-address"]: e["src"].append(rest[2])
        elif rest[:2] == ["match", "destination-address"]: e["dst"].append(rest[2])
        elif rest[:2] == ["match", "application"]: e["app"].append(rest[2])
        elif rest[:2] in (["then", "permit"], ["then", "deny"], ["then", "reject"]):
            e["action"] = rest[1]
            if "tunnel" in rest: e["tunnel"] = True
            if "application-services" in rest and any(x in rest for x in ("idp", "idp-policy")): e["idp"] = True
    return [out[k] for k in order]

def _vpn_zones(d):
    z = _zones(d)
    return {k for k, v in z.items() if any(i.startswith("st0") for i in v["ifs"])}

def _is_vpn(p, vz): return p["tunnel"] or p["pair"][0] in vz or p["pair"][1] in vz

def _ext(c, zones):
    lst = c.lst("external_zones")
    return {z for z in zones if (z in lst if lst else bool(EXT_RX.search(z)))}

def _app_ok(a, ok): return a in ok or re.sub(r"^junos-", "", a) in ok

@rule("JUSX-AG-000083", "junos")
def services_enabled(c):
    d = c.doc; svc = {}
    for s, n in d.st(r"system services \S+"): svc.setdefault(s.split()[2], n)
    for zn, z in _zones(d).items():
        for sv, n in z["svc"]: svc.setdefault(sv, n)
    names = sorted(svc, key=str.lower); ok = c.lst("approved_services")
    if not names: return R("pass", "no device service is enabled", [], [])
    if ok is None: return R("review", f"set the approved services list; enabled (system services and zone host-inbound-traffic): {show(names)}", names, svc.values())
    bad = [s for s in names if s not in ok]
    return R("fail" if bad else "pass", f"not approved: {show(bad)}" if bad else f"only approved services are enabled: {show(names)}", names, [svc[s] for s in (bad or names)])

def _ppsm(c, vpn_only):
    d = c.doc; vz = _vpn_zones(d); pol = [p for p in _policies(d) if p["action"] == "permit" and (not vpn_only or _is_vpn(p, vz))]
    apps = {}
    for p in pol:
        for a in (p["app"] or ["any"]): apps.setdefault(a, []).append(p["line"])
    names = sorted(apps, key=str.lower); ok = c.lst("approved_services_ppsm"); what = "VPN " if vpn_only else ""
    if not pol: return R("na" if vpn_only else "pass", f"no permit {what}policies", [], [])
    if ok is None: return R("review", f"set the approved services (PPSM) list; {what}policies permit: {show(names)}", names, [n for v in apps.values() for n in v])
    bad = [a for a in names if not _app_ok(a, ok)]
    return R("fail" if bad else "pass", f"applications not approved: {show(bad)}" if bad else f"{what}policies permit only approved applications: {show(names)}", names, [n for a in (bad or names) for n in apps[a]])

@rule("JUSX-AG-000087", "junos")
def ppsm_all(c): return _ppsm(c, False)

@rule("JUSX-VN-000017", "junos")
def ppsm_vpn(c): return _ppsm(c, True)

@rule("JUSX-AG-000126", "junos")
def inbound_flows(c):
    d = c.doc; zones = set(_zones(d)) | {p["pair"][0] for p in _policies(d)}; ext = _ext(c, zones)
    pol = [p for p in _policies(d) if p["action"] == "permit" and p["pair"][0] in ext]; ok = c.lst("authorized_flows")
    if not pol: return R("pass", "no permit policy takes traffic from an external zone", [], [])
    flows = lambda p: [f"{p['pair'][0]}>{p['pair'][1]}:{a}" for a in (p["app"] or ["any"])]
    names = sorted(f"{p['name']} ({p['pair'][0]}>{p['pair'][1]})" for p in pol)
    if ok is None: return R("review", f"set the authorized flows list; permit policies from external zones: {show(names)}", names, [p["line"] for p in pol])
    bad = [p for p in pol if p["name"] not in ok and not all(f in ok for f in flows(p))]
    return R("fail" if bad else "pass", f"not authorized: {show(f'{p['name']} ({p['pair'][0]}>{p['pair'][1]})' for p in bad)}" if bad else f"only authorized flows come from external zones: {show(names)}", names, [p["line"] for p in (bad or pol)])

@rule("JUSX-AG-000128", "junos")
def deny_default(c):
    d = c.doc; pol = _policies(d); probs, lines = [], []
    dp = d.st(r"security policies default-policy \S+"); mode = dp[0][0].split()[-1] if dp else "deny-all"
    if mode == "permit-all": probs.append("default-policy is permit-all"); lines += [dp[0][1]]
    for p in pol:
        if p["action"] == "permit" and (not p["src"] or "any" in p["src"]) and (not p["dst"] or "any" in p["dst"]) and (not p["app"] or "any" in p["app"]):
            probs.append(f"policy {p['name']} permits any source, destination and application ({p['pair'][0]}>{p['pair'][1]})"); lines.append(p["line"])
    if not (dp and mode == "deny-all"):
        for pair in sorted({p["pair"] for p in pol}):
            ps = [p for p in pol if p["pair"] == pair]
            if any(p["action"] == "permit" for p in ps) and ps[-1]["action"] not in ("deny", "reject"):
                probs.append(f"no explicit deny at the end of {pair[0]}>{pair[1]}"); lines.append(ps[-1]["line"])
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "no permit-all default or any-any-any permit, and each zone pair ends with a deny or the default is deny-all", [f"default-policy {mode}"], lines or [n for _, n in dp])

def _log_dest(d):
    """[(what, line)]: a security log stream with a host, or a syslog host that receives any/daemon/firewall events."""
    out = [(f"security log stream {s.split()[3]}", n) for s, n in d.st(r"security log stream \S+ host ")]
    for host, fl in sorted(_syslog_hosts(d).items()):
        for fac, lvl, n in fl:
            if fac in ("any", "daemon", "firewall", "external") and lvl != "none": out.append((f"syslog {host} {fac} {lvl}", n)); break
    return out

def _screens(d):
    defined = {s.split()[3] for s, _ in d.st(r"security screen ids-option \S+")}
    return [(z, nm, n) for z, v in sorted(_zones(d).items()) for nm, n in v["screen"] if nm in defined]

def _idp(d):
    act = [(s.split()[-1], n) for s, n in d.st(r"security idp active-policy \S+")]
    pol = [(p["name"], p["line"]) for p in _policies(d) if p["idp"]]
    return act, pol

def _alert(c, mode):
    """mode: 'screen' (a screen on a zone), 'idp' (an active or applied IDP policy) or 'any' (either), plus a log destination."""
    d = c.doc; sc = _screens(d); act, pol = _idp(d); lg = _log_dest(d); idp_on = bool(act or pol); probs = []
    if mode == "screen" and not sc: probs.append("no security screen is applied to a zone")
    if mode == "idp" and not idp_on: probs.append("no IDP policy is active or applied on a security policy")
    if mode == "any" and not (sc or idp_on): probs.append("neither a security screen nor an IDP policy is applied")
    if not lg: probs.append("no syslog host or security log stream receives the events")
    found = [f"screen {nm} on zone {z}" for z, nm, _n in sc] + [f"idp {x}" for x, _ in act + pol] + [w for w, _ in lg]
    lines = [n for _, _, n in sc] + [n for _, n in act + pol + lg]
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "protection is applied and events are forwarded: " + show(found), found, lines)

@rule("JUSX-AG-000146", "junos")
def alert_any(c): return _alert(c, "any")

@rule("JUSX-AG-000147", "junos")
def alert_idp(c): return _alert(c, "idp")

@rule("JUSX-AG-000150", "junos")
def alert_screen(c): return _alert(c, "screen")

@rule("JUSX-VN-000004", "junos")
def vpn_idp(c):
    d = c.doc; vz = _vpn_zones(d); pol = [p for p in _policies(d) if p["action"] == "permit" and _is_vpn(p, vz)]
    if not pol: return R("na", "no permit policy covers a VPN or tunnel zone", [], [])
    bad = [p for p in pol if not p["idp"]]
    return R("fail" if bad else "pass", f"VPN policies without IDP inspection: {show(p['name'] for p in bad)}" if bad else f"every VPN policy applies IDP: {show(p['name'] for p in pol)}",
             [f"{p['name']} ({p['pair'][0]}>{p['pair'][1]})" for p in pol], [p["line"] for p in (bad or pol)])

rule("JUSX-VN-000015", "junos")(mgmt_services)   # system services vs the approved management services list, same check as JUSX-DM-000108

@rule("JUSX-VN-000027", "junos")
def vpn_peers(c):
    d = c.doc; gw = {}
    for s, n in d.st(r"security ike gateway \S+ (address|dynamic)"):
        p = s.split(); gw.setdefault(p[3], []).append((p[5] if p[4] == "address" else "dynamic " + " ".join(p[5:7]), n))
    if not gw: return R("na", "no IKE gateway is configured", [], [])
    peers = sorted({a for v in gw.values() for a, _ in v}, key=str.lower); lines = [n for v in gw.values() for _, n in v]; ok = c.lst("authorized_vpn_peers")
    if ok is None: return R("review", f"set the authorized VPN peers list; IKE gateway peers: {show(peers)}", peers, lines)
    bad = [a for a in peers if a not in ok]
    return R("fail" if bad else "pass", f"peers not authorized: {show(bad)}" if bad else f"only authorized peers: {show(peers)}", peers, lines)
