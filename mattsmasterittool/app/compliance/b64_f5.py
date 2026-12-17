"""B-64 F5 BIG-IP rules (12: ALG 5, Firewall 3, NDM 3 of which 2 need a show command, VPN 1) on the tmsh config (bigip.conf / bigip_base.conf / list output)."""
from __future__ import annotations
import re
from .cfgevidence import rule, R, show

def _s(d, rx):
    """[(tokens, line)] for statements starting with rx."""
    return [(s.split(), n) for s, n in d.st(rx)]

def _objs(d, kind):
    """{name: [(rest tokens, line)]} for 'kind NAME rest...' statements (kind like 'ltm virtual')."""
    k = len(kind.split()); out = {}
    for t, n in _s(d, re.escape(kind) + r" \S+"):
        out.setdefault(t[k], []).append((t[k + 1:], n))
    return out

def _get(rows, key):
    for t, n in rows:
        if t and t[0] == key: return t[1:], n
    return None, 0

def _virtuals(d): return _objs(d, "ltm virtual")

def _afm(d):
    """{policy: [(rule, {"action", "src", "dst", "proto", "ports", "line"})]} in config order."""
    out = {}
    for t, n in _s(d, r"security firewall policy \S+ rules \S+"):
        pol, rn, rest = t[3], t[5], t[6:]
        rules = out.setdefault(pol, [])
        r = next((x for name, x in rules if name == rn), None)
        if r is None: r = {"action": None, "src": False, "dst": False, "proto": None, "ports": [], "line": n}; rules.append((rn, r))
        if rest[:1] == ["action"]: r["action"] = rest[1]; r["line"] = n
        if rest[:1] == ["source"]: r["src"] = True
        if rest[:1] == ["destination"]:
            r["dst"] = True
            if rest[1:2] == ["ports"]: r["ports"] += rest[2:]
        if rest[:1] == ["ip-protocol"]: r["proto"] = rest[1]
    return out

def _list_rule(c, key, found, label):
    """found: {value: line}."""
    ok = c.lst(key)
    if ok is None: return R("review", f"set the {key} list; {label}: {show(found)}", sorted(found), found.values())
    bad = [v for v in sorted(found) if v not in ok]
    return R("fail" if bad else "pass", f"not approved: {show(bad)}" if bad else f"only approved {label}: {show(found)}", sorted(found), [found[v] for v in (bad or found)])

@rule("F5BI-AP-300045", "f5")
def services(c):
    d = c.doc; found = {}
    for svc in ("httpd", "sshd"):
        a = _s(d, rf"sys {svc} allow ")
        if a and not any(x.lower() == "none" for t, _ in a for x in t[3:]): found[svc] = a[0][1]
    s = _s(d, r"sys snmp allowed-addresses ")
    if s: found["snmpd"] = s[0][1]
    for name, rows in _virtuals(d).items():
        dst, ln = _get(rows, "destination"); proto, _ = _get(rows, "ip-protocol")
        if dst: found.setdefault(f"{(proto or ['any'])[0]}/{dst[0].rsplit(':', 1)[-1].split('.')[-1]}", ln)
    if not found: return R("pass", "no management or virtual-server services enabled")
    return _list_rule(c, "approved_services", found, "services")

def _deny_logging(d):
    lp = {}
    for t, n in _s(d, r"security log profile \S+ network \S+ filter log-acl-match-(drop|reject) enabled"): lp.setdefault(t[3], n)
    return lp

@rule("F5BI-AP-300068", "f5")
def afm_attached(c):
    d = c.doc; pols = _afm(d); att = {}
    for name, rows in _virtuals(d).items():
        p, ln = _get(rows, "fw-enforced-policy")
        if p: att[f"{name} -> {p[0]}"] = ln
    for t, n in _s(d, r"security firewall (global-rules|management-ip-rules) enforced-policy \S+"): att[f"{t[2]} -> {t[-1]}"] = n
    for t, n in _s(d, r"(pem policy|security url-filtering|apm policy) "): att.setdefault(" ".join(t[:3]), n)
    lp = _deny_logging(d); probs = []
    if not att: probs.append("no AFM/PEM/URL-filter policy is attached")
    if not lp: probs.append("no security log profile logs denied traffic")
    return R("fail" if probs else "pass", "; ".join(probs) if probs else f"policy attached ({show(att)}) and denies logged ({show(lp)})", sorted(att) + sorted(lp), list(att.values()) + list(lp.values()))

@rule("F5BI-AP-300069", "f5")
def vs_log_profiles(c):
    d = c.doc; vs = _virtuals(d)
    if not vs: return R("na", "no virtual servers")
    sec = {t[3] for t, _ in _s(d, r"security log profile \S+ (network|protocol-security|protocol-inspection|application) ")}
    bad, found, lines = [], [], []
    for name, rows in sorted(vs.items()):
        lps = [t[1] for t, _ in rows if t[:1] == ["security-log-profiles"] and len(t) > 1]
        ok = [p for p in lps if p in sec]; found.append(f"{name}: {', '.join(lps) or 'none'}")
        lines += [n for t, n in rows if t[:1] == ["security-log-profiles"]] or [rows[0][1]]
        if not ok: bad.append(name)
    return R("fail" if bad else "pass", f"virtual servers without a network/protocol-security log profile: {show(bad)}" if bad else "every virtual server has a security log profile", found, lines)

@rule("F5BI-AP-300157", "f5")
def apm_session(c):
    d = c.doc; aps = {k: v for k, v in _objs(d, "apm profile access").items() if k not in ("/Common/access", "access")}
    if not aps: return R("na", "no APM access profiles")
    bad, found, lines = [], [], []
    for name, rows in sorted(aps.items()):
        v, ln = _get(rows, "restrict-to-single-client-ip"); found.append(f"{name}: restrict-to-single-client-ip {v[0] if v else 'false (default)'}"); lines.append(ln or rows[0][1])
        if not v or v[0] != "true": bad.append(name)
    return R("fail" if bad else "pass", f"sessions not bound to the client IP: {show(bad)}" if bad else "every access profile binds the session to the client IP", found, lines)

@rule("F5BI-AP-300159", "f5")
def ssl_ciphers(c):
    d = c.doc; used = {t[1] for rows in _virtuals(d).values() for t, _ in rows if t[:1] == ["profiles"] and len(t) > 1}
    found = {}
    for kind in ("ltm profile client-ssl", "ltm profile server-ssl"):
        for name, rows in _objs(d, kind).items():
            if name not in used: continue
            v, ln = _get(rows, "ciphers"); g, gl = _get(rows, "cipher-group")
            if g and g[0] != "none": found[f"cipher-group {g[0]}"] = gl
            elif v: found[v[0]] = ln
            else: found["DEFAULT (inherited)"] = rows[0][1]
    if not found: return R("na", "no SSL profiles on virtual servers")
    return _list_rule(c, "approved_suites", found, "cipher strings")

def _anyany(r): return not r["src"] and not r["dst"]

@rule("F5BI-FW-300020", "f5")
def deny_all(c):
    pols = _afm(c.doc)
    if not pols: return R("fail", "no AFM firewall policy")
    bad, found, lines = [], [], []
    for pol, rules in sorted(pols.items()):
        last = rules[-1][1]; found.append(f"{pol}: last rule {rules[-1][0]} {last['action']}"); lines.append(last["line"])
        if not (last["action"] in ("drop", "reject") and _anyany(last)): bad.append(f"{pol} does not end in a drop/reject-all rule")
        early = [(rn, r) for rn, r in rules[:-1] if r["action"] in ("accept", "accept-decisively") and _anyany(r)]
        for rn, r in early: bad.append(f"{pol} rule {rn} accepts any/any"); lines.append(r["line"])
    return R("fail" if bad else "pass", "; ".join(bad) if bad else "every AFM policy ends in drop/reject-all with no any/any accept above it", found, lines)

@rule("F5BI-FW-300021", "f5")
def alerts(c):
    d = c.doc; pubs = {}
    for t, n in _s(d, r"security log profile \S+ network \S+ publisher \S+"): pubs.setdefault(t[-1], n)
    dests = {t[4]: n for t, n in _s(d, r"sys log-config destination (remote-syslog|remote-high-speed-log|splunk|arcsight|ipfix) \S+")}
    good, lines = [], list(pubs.values())
    for t, n in _s(d, r"sys log-config publisher \S+ destinations \S+"):
        if t[3] in pubs and t[5] in dests: good.append(f"{t[3]} -> {t[5]}"); lines += [n, dests[t[5]]]
    snmp = _s(d, r"sys snmp traps ")
    if snmp: good.append("snmp traps"); lines.append(snmp[0][1])
    if not pubs and not snmp: return R("fail", "no AFM log profile publishes events to an alert destination")
    return R("pass" if good else "fail", f"events reach: {show(good)}" if good else "the log publisher has no remote destination", good or sorted(pubs), lines)

@rule("F5BI-FW-300033", "f5")
def afm_services(c):
    pols = _afm(c.doc); found = {}
    for pol, rules in pols.items():
        for rn, r in rules:
            if r["action"] in ("accept", "accept-decisively"):
                for p in (r["ports"] or ["any"]): found.setdefault(f"{r['proto'] or 'any'}/{p}", r["line"])
    if not pols: return R("fail", "no AFM firewall policy")
    if not found: return R("pass", "AFM policies accept nothing")
    return _list_rule(c, "approved_inbound_services", found, "services accepted")

@rule("F5BI-DM-300033", "f5")
def log_storage(c):
    return R("review", "needs a show command: log storage capacity (tmsh show sys disk / df of /var/log) is runtime state, not in the config")

@rule("F5BI-DM-300039", "f5")
def signed_sw(c):
    return R("review", "needs a show command: software image signature verification state is not in the config files")

@rule("F5BI-DM-300057", "f5")
def idle(c):
    d = c.doc; mx = c.num("asa_f5_idle_max_min", 5) * 60; probs, found, lines = [], [], []
    for rx, default, label in ((r"sys httpd auth-pam-idle-timeout \d+", 1200, "httpd auth-pam-idle-timeout"), (r"sys sshd inactivity-timeout \d+", 0, "sshd inactivity-timeout"),
                               (r"sys global-settings console-inactivity-timeout \d+", 0, "console-inactivity-timeout")):
        s = d.st(rx); v = int(s[0][0].split()[-1]) if s else default
        found.append({"scope": label, "value": v}); lines.append(s[0][1] if s else 0)
        if v == 0 or v > mx: probs.append(f"{label}={v}s")
    return R("fail" if probs else "pass", f"over {mx}s or unset: {show(probs)}" if probs else f"management sessions time out within {mx}s", found, lines)

@rule("F5BI-VN-300040", "f5")
def ipsec_suites(c):
    d = c.doc; found = {}
    for t, n in _s(d, r"net ipsec (ike-peer|ipsec-policy) \S+ (phase1-(encrypt|hash)-algorithm|phase1-perfect-forward-secrecy|ike-phase2-(auth|encrypt)-algorithm|ike-phase2-perfect-forward-secrecy) "):
        for v in t[5:]: found.setdefault(v, n)
    if not found: return R("na", "no IPsec peers or policies")
    return _list_rule(c, "approved_suites", found, "algorithms")
