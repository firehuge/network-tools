"""B-64 Cisco IOS-XE switch and NDM rules on the running-config indentation tree: Switch L2S (2: CISC-L2-000090, CISC-L2-000180) and the logging rule that the
Router NDM and Switch NDM rows share (CISC-ND-001450). Router and switch rows with the same id use the same code."""
from __future__ import annotations
import re
from .cfgevidence import rule, R, show
from .b64_ios import _ifaces, _ifname

DOWN_RX = re.compile(r"downlink|access|user|host|endpoint|edge", re.I)

@rule("CISC-L2-000180", "ios")
def rapid_stp(c):
    t = c.doc.tree; n = t.first(r"spanning-tree mode \S+")
    mode = n.text.split()[-1] if n else "pvst (default)"
    return R("pass" if n and mode in ("rapid-pvst", "mst") else "fail", f"spanning-tree mode is {mode}" + ("" if n and mode in ("rapid-pvst", "mst") else "; rapid-pvst or mst is required"), [f"spanning-tree mode {mode}"], [n.line] if n else [])

@rule("CISC-L2-000090", "ios")
def root_guard(c):
    ok = c.lst("access_downlink_ports"); ok_l = {x.lower() for x in ok or []}; ports = []
    for i in _ifaces(c.doc.tree):
        d = i.first(r"description ")
        if _ifname(i).lower() in ok_l or (d and DOWN_RX.search(d.text)): ports.append((_ifname(i), i))
    if not ports: return R("review", "no downlink port is named in the access_downlink_ports list or described as a downlink, access or host port; set the list", [], [])
    bad = [(n, i) for n, i in ports if not i.first(r"spanning-tree guard root")]
    lines = [i.line for _n, i in (bad or ports)] + [g.line for _n, i in ports for g in [i.first(r"spanning-tree guard root")] if g and not bad]
    return R("fail" if bad else "pass", f"root guard missing on: {show(n for n, _ in bad)}" if bad else f"root guard is on every downlink port: {show(n for n, _ in ports)}", [n for n, _ in ports], lines)

@rule("CISC-ND-001450", "ios")
def two_log_hosts(c):
    hosts = {}
    for n in c.doc.tree.find(r"logging (host\s+)?(ipv[46]\s+)?[^\s]+"):
        p = n.text.split()[1:]
        if p and p[0] == "host": p = p[1:]
        if p and p[0] in ("ipv4", "ipv6"): p = p[1:]
        if p and (re.match(r"\d+\.\d+\.\d+\.\d+$", p[0]) or re.match(r"[0-9a-fA-F:]+:[0-9a-fA-F:]+$", p[0]) or (n.text.startswith("logging host") and re.match(r"[\w.-]+\.[\w.-]+$", p[0]))):
            hosts.setdefault(p[0], n.line)
    names = sorted(hosts, key=str.lower)
    return R("pass" if len(names) >= 2 else "fail", f"{len(names)} distinct logging host(s): {show(names)} (at least 2 required)", names, hosts.values())
