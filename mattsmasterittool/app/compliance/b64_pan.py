"""B-64 PAN-OS ALG rules (14, Palo_Alto_Networks_ALG V3R4) on the XML config export. Element line numbers come from cfgfacts.pan_xml."""
from __future__ import annotations
import re
from .cfgevidence import rule, R, show
from .cfgfacts import ln, tx, members

DENY = ("deny", "drop", "reset-client", "reset-server", "reset-both")
EXT_RX = re.compile(r"untrust|outside|internet|external|wan", re.I)
TARGETS = ("send-syslog", "send-email", "send-snmptrap", "send-http")
PREDEF = ("default", "strict")

def _scopes(x):
    """(name, element) for shared and every vsys, alphabetical by name."""
    out = [("shared", x.find("shared"))] + [(v.get("name"), v) for v in x.findall("devices/entry/vsys/entry")]
    return [(n, e) for n, e in out if e is not None]

def _rules(x):
    out = []
    for _n, sc in _scopes(x):
        for base in ("rulebase", "pre-rulebase", "post-rulebase"):
            for e in sc.findall(f"{base}/security/rules/entry"):
                if tx(e.find("disabled")) == "yes": continue
                prof = {}
                for k in ("virus", "spyware", "vulnerability", "wildfire-analysis", "url-filtering"):
                    m = members(e, f"profile-setting/profiles/{k}/member")
                    if m: prof[k] = m
                grp = members(e, "profile-setting/group/member")
                out.append(dict(name=e.get("name"), line=ln(e), frm=members(e, "from/member"), to=members(e, "to/member"), src=members(e, "source/member"),
                                dst=members(e, "destination/member"), app=members(e, "application/member"), svc=members(e, "service/member"),
                                action=tx(e.find("action")) or "allow", log_start=tx(e.find("log-start")) == "yes", log_end=tx(e.find("log-end")) != "no",
                                log_setting=tx(e.find("log-setting")), prof=prof, group=grp[0] if grp else "", type=tx(e.find("rule-type")) or "universal"))
    return out

def _groups(x):
    g = {}
    for _n, sc in _scopes(x):
        for e in sc.findall("profile-group/entry"):
            g[e.get("name")] = {k: members(e, f"{k}/member") for k in ("virus", "spyware", "vulnerability", "wildfire-analysis", "url-filtering")}
    return g

def _profiles(r, groups):
    p = dict(r["prof"])
    for k, v in (groups.get(r["group"]) or {}).items():
        if v and k not in p: p[k] = v
    return p

def _fwd(x):
    """log-forwarding profiles: name -> {log_type: [targets]}, plus the line of each profile."""
    out, lines = {}, {}
    for _n, sc in _scopes(x):
        for e in sc.findall("log-settings/profiles/entry"):
            d = {}
            for m in e.findall("match-list/entry"):
                t = [k for k in TARGETS if m.find(k) is not None and (list(m.find(k)) or tx(m.find(k)))]
                if t: d.setdefault(tx(m.find("log-type")) or "traffic", []).extend(t)
            out[e.get("name")] = d; lines[e.get("name")] = ln(e)
    return out, lines

def _ext(c, zones):
    lst = c.lst("external_zones")
    return {z for z in zones if (z in lst if lst else bool(EXT_RX.search(z)))}

def _zones(x):
    z = {}
    for _n, sc in _scopes(x):
        for e in sc.findall("zone/entry"): z[e.get("name")] = e
    return z

def _allow(rs): return [r for r in rs if r["action"] == "allow"]
def _need(c):
    x = c.doc.xml; rs = _rules(x)
    return x, rs

def _flows(r):
    return [f"{a}>{b}:{p}" for a in r["frm"] or ["any"] for b in r["to"] or ["any"] for p in r["app"] or ["any"]]

def _logged_fwd(r, fwd, types=("traffic",)):
    prof = fwd.get(r["log_setting"])
    return bool(prof) and any(prof.get(t) for t in types)

@rule("PANW-AG-000038", "pan")
def ppsm(c):
    x, rs = _need(c); al = _allow(rs); ok = c.lst("approved_services_ppsm")
    found = sorted({f"{p}" for r in al for p in (r["app"] + [s for s in r["svc"] if s not in ("application-default",)])} , key=str.lower)
    lines = [r["line"] for r in al]
    if not al: return R("pass", "no allow rules", [], [])
    if ok is None: return R("review", f"set the approved applications/services list (PPSM); allow rules use: {show(found)}", found, lines)
    bad = [v for v in found if v not in ok]
    return R("fail" if bad else "pass", f"not on the approved list: {show(bad)}" if bad else f"every application/service in {len(al)} allow rule(s) is approved", bad or found,
             [r["line"] for r in al if set(r["app"] + r["svc"]) & set(bad)] if bad else lines)

@rule("PANW-AG-000051", "pan")
def last_deny(c):
    x, rs = _need(c); probs, lines = [], []
    anyall = [r for r in _allow(rs) if r["src"] == ["any"] and r["dst"] == ["any"] and r["app"] == ["any"]]
    if anyall: probs.append("allow any/any/any: " + show(r["name"] for r in anyall)); lines += [r["line"] for r in anyall]
    if not rs: probs.append("no security rules")
    else:
        last = rs[-1]; lines.append(last["line"])
        if last["action"] not in DENY or last["frm"] != ["any"] or last["to"] != ["any"] or not last["log_end"]:
            probs.append(f"last rule {last['name']!r} is not a logged deny from any to any")
    intra = None
    for _n, sc in _scopes(x):
        for e in sc.findall("rulebase/default-security-rules/rules/entry"):
            if e.get("name") == "intrazone-default": intra = e
    if intra is None or tx(intra.find("log-end")) != "yes": probs.append("intrazone-default is not logged (log-end yes)")
    if intra is not None: lines.append(ln(intra))
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "last rule is a logged deny any/any, no any/any/any allow, intrazone-default logged",
             [r["name"] for r in rs[-1:]], lines)

PAN_SESS = {"timeout-tcp": 3600, "timeout-udp": 30, "timeout-icmp": 6, "timeout-default": 30}
@rule("PANW-AG-000052", "pan")
def session_timeout(c):
    x = c.doc.xml; mx = c.num("pan_session_idle_max_min", 15) * 60; found, bad, lines = [], [], []
    s = x.find("devices/entry/deviceconfig/setting/session")
    st = x.find("devices/entry/deviceconfig/setting"); lines.append(ln(s) if s is not None else ln(st) if st is not None else 0)
    for k, d in PAN_SESS.items():
        el = s.find(k) if s is not None else None
        v = int(tx(el)) if el is not None and tx(el).isdigit() else d
        if el is not None: lines.append(ln(el))
        found.append({"scope": k, "value": v, "default": el is None})
        if v > mx: bad.append(f"{k}={v}s{' (default)' if el is None else ''}")
    return R("fail" if bad else "pass", (f"over {mx}s: " + ", ".join(bad)) if bad else f"all session timeouts <= {mx}s", found, lines)

@rule("PANW-AG-000107", "pan")
def inbound_flows(c):
    x, rs = _need(c); ext = _ext(c, _zones(x)); ok = c.lst("authorized_flows")
    inb = [r for r in _allow(rs) if set(r["frm"]) & ext or r["frm"] == ["any"]]
    flows = sorted({f for r in inb for f in _flows(r)}, key=str.lower)
    if not inb: return R("pass", f"no allow rules from an external zone ({show(ext)})", [], [])
    if ok is None: return R("review", f"set the authorized flows list; inbound allow rules: {show(r['name'] for r in inb)}", flows, [r["line"] for r in inb])
    bad = [r for r in inb if r["name"] not in ok and not all(f in ok for f in _flows(r))]
    return R("fail" if bad else "pass", f"inbound rules not authorized: {show(r['name'] for r in bad)}" if bad else "every inbound allow rule is on the authorized flows list",
             flows, [r["line"] for r in (bad or inb)])

@rule("PANW-AG-000112", "pan")
def appid(c):
    x, rs = _need(c); bad, lines = [], []
    for r in _allow(rs):
        why = [w for w, cond in (("application any", r["app"] == ["any"]), ("service not application-default", r["svc"] != ["application-default"])) if cond]
        if why: bad.append(f"{r['name']} ({', '.join(why)})"); lines.append(r["line"])
    for r in rs:
        if r["action"] in DENY and not r["log_end"]: bad.append(f"{r['name']} (deny not logged)"); lines.append(r["line"])
    return R("fail" if bad else "pass", ("rules: " + show(bad)) if bad else "allow rules use App-ID with application-default; deny rules are logged", bad, lines or [r["line"] for r in rs])

def _deny_fwd(c, types, any_target):
    x, rs = _need(c); fwd, fl = _fwd(x); bad, lines = [], []
    deny = [r for r in rs if r["action"] in DENY]
    for r in deny:
        prof = fwd.get(r["log_setting"]) or {}
        tg = prof.get("traffic") or []
        ok = r["log_end"] and r["log_setting"] and (bool(tg) if any_target else "send-syslog" in tg)
        if not ok: bad.append(r["name"]); lines.append(r["line"])
    if not deny: return R("fail", "no deny rule found", [], [])
    lines += [fl[r["log_setting"]] for r in deny if r["log_setting"] in fl]
    need = "a forwarding target (syslog, email, SNMP or HTTP)" if any_target else "syslog forwarding"
    return R("fail" if bad else "pass", f"deny rules without log-end and a log-forwarding profile with {need}: {show(bad)}" if bad else f"every deny rule is logged and forwarded ({need})",
             [r["name"] + " -> " + (r["log_setting"] or "no profile") for r in deny], lines)

@rule("PANW-AG-000113", "pan")
def deny_syslog(c): return _deny_fwd(c, ("traffic",), False)

@rule("PANW-AG-000114", "pan")
def deny_target(c): return _deny_fwd(c, ("traffic",), True)

def _interzone(c, outbound):
    x, rs = _need(c); ext = _ext(c, _zones(x)); fwd, _fl = _fwd(x); bad, sel = [], []
    for r in _allow(rs):
        fr, to = set(r["frm"]), set(r["to"])
        if r["type"] == "intrazone" or (fr == to and "any" not in fr): continue
        cross = (to & ext and not fr & ext) if outbound else (not fr & ext and not to & ext)
        if not cross: continue
        sel.append(r)
        if not ((r["log_end"] or (r["log_start"] and not outbound)) and _logged_fwd(r, fwd)): bad.append(r)
    what = "outbound interzone" if outbound else "internal interzone"
    if not sel: return R("na", f"no {what} allow rules")
    return R("fail" if bad else "pass", f"{what} rules not logged with a forwarding profile: {show(r['name'] for r in bad)}" if bad else f"{len(sel)} {what} rule(s) logged and forwarded",
             [r["name"] for r in sel], [r["line"] for r in (bad or sel)])

@rule("PANW-AG-000115", "pan")
def internal_log(c): return _interzone(c, False)

@rule("PANW-AG-000116", "pan")
def outbound_log(c): return _interzone(c, True)

def _threat_fwd(x):
    fwd, fl = _fwd(x)
    return {n: fl[n] for n, d in fwd.items() if d.get("threat")}

def _custom_ok(x, kind, names):
    """Custom anti-spyware / vulnerability profiles must block or alert (not allow) on critical and high. Predefined default/strict pass."""
    bad, lines = [], []
    tag = {"spyware": "spyware", "vulnerability": "vulnerability"}[kind]
    for _n, sc in [(n, e) for n, e in ( ("s", x.find("shared")), *[(v.get("name"), v) for v in x.findall("devices/entry/vsys/entry")] ) if e is not None]:
        for e in sc.findall(f"profiles/{tag}/entry"):
            if e.get("name") not in names: continue
            lines.append(ln(e)); sev_ok = set()
            for rr in e.findall("rules/entry"):
                act = next(iter(rr.find("action") or []), None)
                a = act.tag if act is not None else "default"
                if a != "allow":
                    for s in members(rr, "severity/member"): sev_ok.add(s)
            if not {"critical", "high"} <= sev_ok and "any" not in sev_ok: bad.append(e.get("name"))
    return bad, lines

def _threat_rule(c, kinds, check_custom=True, extra=None):
    x, rs = _need(c); groups = _groups(x); tf = _threat_fwd(x); bad, lines, missing_custom = [], [], []
    al = _allow(rs)
    for r in al:
        p = _profiles(r, groups); miss = [k for k in kinds if not p.get(k)]
        if miss: bad.append(f"{r['name']} (no {'/'.join(miss)})"); lines.append(r["line"])
    if check_custom:
        for k in kinds:
            if k in ("spyware", "vulnerability"):
                names = {n for r in al for n in _profiles(r, groups).get(k, []) if n not in PREDEF}
                b, l = _custom_ok(x, k, names); missing_custom += [f"{k} profile {n} does not block/alert on critical+high" for n in b]; lines += l
    probs = bad + missing_custom + ([] if tf else ["no log-forwarding profile forwards threat logs"])
    if extra: probs += extra[0]; lines += extra[1]
    lines += list(tf.values())
    if not al: return R("na", "no allow rules") if tf else R("fail", "no log-forwarding profile forwards threat logs", [], lines)
    return R("fail" if probs else "pass", show(probs, 8) if probs else f"{len(al)} allow rule(s) carry {'/'.join(kinds)} profiles; threat logs forwarded ({show(tf)})",
             sorted(tf) + [f"{r['name']}: " + ", ".join(f"{k}={'/'.join(v)}" for k, v in sorted(_profiles(r, groups).items())) for r in al], lines)

@rule("PANW-AG-000118", "pan")
def threat_profiles(c): return _threat_rule(c, ("spyware", "vulnerability"), check_custom=False)

@rule("PANW-AG-000119", "pan")
def spyware_vuln_high(c): return _threat_rule(c, ("spyware", "vulnerability"))

@rule("PANW-AG-000120", "pan")
def spyware_vuln_high2(c): return _threat_rule(c, ("spyware", "vulnerability"))

@rule("PANW-AG-000121", "pan")
def zone_protection(c):
    x = c.doc.xml; zones = _zones(x); ext = _ext(c, zones); probs, lines, found = [], [], []
    zpp = {}
    for e in x.findall("devices/entry/network/profiles/zone-protection-profile/entry"):
        zpp[e.get("name")] = (e.find("flood") is not None and len(list(e.find("flood"))) > 0, ln(e))
    if not ext: return R("review", "no external zone identified; set the external zones list", sorted(zones), [ln(z) for z in zones.values()])
    for z in sorted(ext):
        el = zones[z].find("network/zone-protection-profile"); p = tx(el)
        found.append(f"{z}: {p or 'none'}"); lines.append(ln(el) if el is not None else ln(zones[z]))
        if not p or p not in zpp or not zpp[p][0]: probs.append(f"zone {z} has no zone-protection profile with flood protection")
        elif p in zpp: lines.append(zpp[p][1])
    if not _threat_fwd(x): probs.append("no log-forwarding profile forwards threat logs")
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "external zones carry flood protection; threat logs forwarded", found, lines)

@rule("PANW-AG-000122", "pan")
def av_wildfire(c):
    x = c.doc.xml; extra_p, extra_l = [], []
    for _n, sc in [(n, e) for n, e in (("s", x.find("shared")), *[(v.get("name"), v) for v in x.findall("devices/entry/vsys/entry")]) if e is not None]:
        for e in sc.findall("profiles/virus/entry"):
            for d in e.findall("decoder/entry"):
                a = tx(d.find("action"))
                if a == "allow": extra_p.append(f"antivirus profile {e.get('name')} decoder {d.get('name')} action allow"); extra_l.append(ln(d))
    return _threat_rule(c, ("virus", "wildfire-analysis"), check_custom=False, extra=(extra_p, extra_l))
