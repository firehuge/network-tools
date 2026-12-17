"""B-64 Junos SRX NDM rules (13, Juniper_SRX_Services_Gateway_NDM) on curly-brace or display-set configs (cfgfacts flattens both to statements)."""
from __future__ import annotations
import re
from .cfgevidence import rule, R, show

PREDEF = {"super-user": ["all"], "operator": ["clear", "network", "reset", "trace", "view"], "read-only": ["view"], "unauthorized": []}
LOG_OK = ("any", "info", "notice")

def _classes(d):
    """{class: {"perms": [...], "idle": int|None, "line": n, "predefined": bool}} for classes defined or used."""
    out = {}
    for s, n in d.st(r"system login class \S+"):
        p = s.split(); c = out.setdefault(p[3], {"perms": [], "idle": None, "line": n, "predefined": False})
        if len(p) > 5 and p[4] == "permissions": c["perms"].append(p[5])
        if len(p) > 5 and p[4] == "idle-timeout": c["idle"] = int(p[5]); c["idle_line"] = n
    for u in _users(d, True).values():
        c = u["class"]
        if c and c not in out: out[c] = {"perms": list(PREDEF.get(c, [])), "idle": None, "line": u["line"], "predefined": c in PREDEF}
    return out

def _users(d, include_template=False):
    out = {}
    for s, n in d.st(r"system login user \S+"):
        p = s.split(); u = out.setdefault(p[3], {"class": None, "line": n})
        if len(p) > 5 and p[4] == "class": u["class"] = p[5]; u["line"] = n
    if not include_template: out.pop("remote", None)
    return out

def _roster(c, key, rights):
    """Classes that hold any of the rights, used by someone or defined; compared with an organization list."""
    cls = _classes(c.doc); used = {u["class"] for u in _users(c.doc, True).values()}
    cand = sorted((k for k, v in cls.items() if set(v["perms"]) & set(rights) and (k in used or not v["predefined"])), key=str.lower)
    lines = [cls[k]["line"] for k in cand]
    ok = c.lst(key)
    if not cand: return R("pass", f"no login class holds {'/'.join(rights)}", [], [])
    if ok is None: return R("review", f"set the {key} list; classes holding {'/'.join(rights)}: {show(cand)}", cand, lines)
    bad = [k for k in cand if k not in ok]
    return R("fail" if bad else "pass", f"not authorized: {show(bad)}" if bad else f"only authorized classes hold {'/'.join(rights)}: {show(cand)}", cand, lines)

@rule("JUSX-DM-000025", "junos")
def users_class(c):
    d = c.doc; us = _users(d, True); probs, lines = [], []
    nocls = sorted(k for k, u in us.items() if not u["class"])
    if nocls: probs.append("users without a class: " + show(nocls)); lines += [us[k]["line"] for k in nocls]
    order = d.st(r"system authentication-order ")
    remote = [s.split()[2] for s, _ in order if s.split()[2] in ("radius", "tacplus", "ldap")]
    lines += [n for _, n in order]
    if not remote: probs.append("authentication-order has no RADIUS/TACACS+ server")
    return R("fail" if probs else "pass", "; ".join(probs) if probs else f"every user has a class; authentication-order uses {show(remote)}",
             [f"{k}: {u['class']}" for k, u in sorted(us.items())] + [s for s, _ in order], lines)

@rule("JUSX-DM-000077", "junos")
def update_classes(c): return _roster(c, "authorized_update_classes", ("all", "maintenance"))

@rule("JUSX-DM-000108", "junos")
def mgmt_services(c):
    d = c.doc; svc = {}
    for s, n in d.st(r"system services \S+"): svc.setdefault(s.split()[2], n)
    names = sorted(svc, key=str.lower); ok = c.lst("approved_mgmt_services")
    if ok is None: return R("review", f"set the approved management services list; enabled: {show(names)}", names, svc.values())
    bad = [s for s in names if s not in ok]
    return R("fail" if bad else "pass", f"not approved: {show(bad)}" if bad else f"only approved services: {show(names)}", names, [svc[s] for s in (bad or names)])

@rule("JUSX-DM-000115", "junos")
def last_resort(c):
    us = _users(c.doc)
    names = sorted(us, key=str.lower)
    return R("pass" if len(us) == 1 else "fail", f"{len(us)} local account(s): {show(names)} (expected 1 account of last resort)", names, [u["line"] for u in us.values()])

@rule("JUSX-DM-000156", "junos")
def idle_timeout(c):
    mx = c.num("junos_idle_max_min", 10); cls = _classes(c.doc); bad, found, lines = [], [], []
    for k in sorted(cls, key=str.lower):
        v = cls[k]; found.append({"scope": f"login class {k}", "value": v["idle"]}); lines.append(v.get("idle_line") or v["line"])
        if v["idle"] is None or v["idle"] > mx: bad.append(f"{k}={v['idle'] if v['idle'] is not None else 'none'}")
    if not cls: return R("fail", "no login classes")
    return R("fail" if bad else "pass", f"idle-timeout over {mx} min or missing: {show(bad)}" if bad else f"every class has idle-timeout <= {mx} min", found, lines)

@rule("JUSX-DM-000007", "junos")
def idle_and_limits(c):
    d = c.doc; cls = _classes(d); probs, lines = [], []
    miss = sorted(k for k, v in cls.items() if v["idle"] is None)
    if miss: probs.append("classes without idle-timeout: " + show(miss)); lines += [cls[k]["line"] for k in miss]
    ssh = d.st(r"system services ssh"); lim = d.st(r"system services ssh (connection-limit|rate-limit|max-sessions-per-connection) ")
    if ssh and not lim: probs.append("ssh has no connection-limit or rate-limit"); lines += [n for _, n in ssh[:1]]
    web = d.st(r"system services web-management"); wl = d.st(r"system services web-management session session-limit ")
    if web and not wl: probs.append("web-management has no session-limit"); lines += [n for _, n in web[:1]]
    lines += [n for _, n in lim + wl]
    return R("fail" if probs else "pass", "; ".join(probs) if probs else "idle-timeout on every class; management session limits set", [s for s, _ in lim + wl], lines)

def _syslog_hosts(d):
    h = {}
    for s, n in d.st(r"system syslog host \S+ \S+ \S+"):
        p = s.split(); h.setdefault(p[3], []).append((p[4], p[5], n))
    return h

def _change_events(c):
    d = c.doc; h = _syslog_hosts(d); good, lines = [], []
    for host, fl in sorted(h.items()):
        for fac, lvl, n in fl:
            if fac in ("any", "interactive-commands", "change-log", "authorization") and lvl in LOG_OK: good.append(f"{host} {fac} {lvl}"); lines.append(n)
    if not h: return R("fail", "no remote syslog host is configured")
    return R("pass" if good else "fail", f"forwarded to: {show(good)}" if good else "syslog hosts do not receive account/configuration-change events at notice or above: " + show(h),
             good or sorted(h), lines or [n for fl in h.values() for _, _, n in fl])

for _rid in ("JUSX-DM-000019", "JUSX-DM-000020", "JUSX-DM-000021", "JUSX-DM-000022"): rule(_rid, "junos")(_change_events)

@rule("JUSX-DM-000039", "junos")
def audit_roles(c): return _roster(c, "authorized_audit_roles", ("all", "system-control"))

@rule("JUSX-DM-000099", "junos")
def component_events(c):
    d = c.doc; h = _syslog_hosts(d); good = [(f"{host} {fac} {lvl}", n) for host, fl in sorted(h.items()) for fac, lvl, n in fl if fac in ("any", "daemon") and lvl != "none"]
    tg = d.st(r"snmp trap-group \S+"); cats = d.st(r"snmp trap-group \S+ categories ")
    chassis = [n for s, n in cats if s.split()[-1] == "chassis"] if cats else [n for _, n in tg if " targets " in _ + " "]
    probs = ([] if good else ["no syslog host receives daemon/any events"]) + ([] if (tg and (chassis or not cats)) else ["no SNMP trap-group sends chassis events"])
    return R("fail" if probs else "pass", "; ".join(probs) if probs else f"component events go to syslog ({show(g for g, _ in good)}) and an SNMP trap-group",
             [g for g, _ in good] + sorted({s.split()[2] for s, _ in tg}), [n for _, n in good] + (chassis or [n for _, n in tg[:1]]))

@rule("JUSX-DM-000165", "junos")
def log_roles(c):
    d = c.doc; wr = d.st(r"system syslog file \S+ .*world-readable")
    res = _roster(c, "authorized_log_roles", ("all", "view", "trace", "security"))
    if wr:
        return R("fail", "log files are world-readable: " + show(s.split()[3] for s, _ in wr) + ("; " + res["reason"] if res["verdict"] != "pass" else ""),
                 res["facts"], res["lines"] + [n for _, n in wr])
    return res
