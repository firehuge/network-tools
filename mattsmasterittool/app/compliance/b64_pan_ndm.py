"""B-64 PAN-OS NDM rules (2, Palo_Alto_Networks_NDM V3R4) on the XML config export: interface management profiles (PANW-NM-000046) and automatic threat / antivirus
updates with threat log forwarding (PANW-NM-000131)."""
from __future__ import annotations
from .cfgevidence import rule, R, show
from .cfgfacts import ln, tx
from .b64_pan import _threat_fwd

SERVICES = ("http", "http-ocsp", "https", "ping", "response-pages", "snmp", "ssh", "telnet", "userid-service", "userid-syslog-listener-ssl", "userid-syslog-listener-udp")
CLEARTEXT = ("http", "telnet")

@rule("PANW-NM-000046", "pan")
def mgmt_profiles(c):
    x = c.doc.xml; ok = c.lst("approved_mgmt_services"); probs, lines, found = [], [], []; used = {}
    for e in x.findall("devices/entry/network/profiles/interface-management-profile/entry"):
        name = e.get("name"); on = [(s, ln(e.find(s))) for s in SERVICES if e.find(s) is not None and tx(e.find(s)) == "yes"]
        if not on: continue
        found += [f"{name}: {s}" for s, _ in on]; lines += [n for _, n in on]
        for s, n in on: used.setdefault(s, []).append(n)
        for s, n in on:
            if s in CLEARTEXT: probs.append(f"{name} enables cleartext {s}")
        if e.find("permitted-ip/entry") is None: probs.append(f"{name} has no permitted-ip list"); lines.append(ln(e))
    names = sorted(used, key=str.lower)
    if ok is not None:
        bad = [s for s in names if s not in ok and s not in CLEARTEXT]
        if bad: probs.append(f"{show(bad)} not approved")
    if probs: return R("fail", "; ".join(sorted(set(probs))), found, lines)
    if not names: return R("pass", "no interface management profile enables a management service", [], [])
    if ok is None: return R("review", f"set the approved management services list; profiles enable: {show(names)}", found, lines)
    return R("pass", f"profiles enable only approved services, each limited by permitted-ip: {show(names)}", found, lines)

@rule("PANW-NM-000131", "pan")
def auto_updates(c):
    x = c.doc.xml; probs, found, lines = [], [], []
    for kind, label in (("threats", "threat"), ("anti-virus", "antivirus")):
        sch = x.find(f"devices/entry/deviceconfig/system/update-schedule/{kind}/recurring")
        act = None if sch is None else next((a for a in sch.iter("action")), None)
        if sch is None or not list(sch): probs.append(f"no recurring {label} update schedule")
        elif act is None or tx(act) != "download-and-install": probs.append(f"{label} updates are not set to download-and-install"); lines.append(ln(sch))
        else: found.append(f"{label} updates: {[c.tag for c in sch][0]} {tx(act)}"); lines.append(ln(act))
    fwd = _threat_fwd(x)
    if not fwd: probs.append("no log forwarding profile forwards threat logs")
    else: found.append("threat log forwarding: " + show(fwd)); lines += list(fwd.values())
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "threat and antivirus updates are scheduled to install automatically and threat logs are forwarded", found, lines)
