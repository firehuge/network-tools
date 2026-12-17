"""B-64 FortiGate rules (9: Fortinet_FortiGate_Firewall 4, Fortinet_FortiGate_Firewall_NDM 5) on the FortiOS config tree (config / edit / set; VDOM blocks nest the same way).
A backup omits settings that are at their default, so a missing 'set' means the default: policy action is deny, interface allowaccess is empty, syslogd status is disable.
FGFW-ND-000185 reads MMIT's own capture records (meta), not the configuration."""
from __future__ import annotations
import datetime as dt, re
from .cfgevidence import rule, R, show

EXT_RX = re.compile(r"wan|outside|untrust|internet|external|isp", re.I)
TOK = re.compile(r'"[^"]*"|\S+')

def _walk(n):
    for k in n.kids:
        yield k; yield from _walk(k)

def _blocks(d, path):
    return [n for n in _walk(d.tree) if n.text.lower() == "config " + path]

def _ents(d, path):
    return [e for b in _blocks(d, path) for e in b.kids if e.text.startswith("edit ")]

def _nm(e): return e.text[5:].strip().strip('"')

def _set(n, key):
    """([values], line) of 'set key v1 v2', or ([], 0) when the key is not set (default)."""
    for k in n.kids:
        m = re.match(r"set\s+" + re.escape(key) + r"\s+(.*)$", k.text)
        if m: return [t.strip('"') for t in TOK.findall(m.group(1))], k.line
    return [], 0

def _lc(x): return str(x).lower()
def _in(x, lst): return _lc(x) in {_lc(i) for i in lst}

def _external(c):
    lst = c.lst("external_interfaces")
    if lst is not None: return {_lc(x) for x in lst}
    out = set()
    for e in _ents(c.doc, "system interface"):
        role, _l = _set(e, "role")
        if (role and role[0] == "wan") or EXT_RX.search(_nm(e)): out.add(_lc(_nm(e)))
    return out

def _policies(d):
    out = []
    for e in _ents(d, "firewall policy"):
        st, _ = _set(e, "status"); act, al = _set(e, "action"); nm, _ = _set(e, "name")
        out.append(dict(id=_nm(e), name=nm[0] if nm else _nm(e), line=e.line, action_line=al or e.line, enabled=not st or st[0] != "disable", accept=bool(act) and act[0] == "accept",
                        src=_set(e, "srcintf")[0], svc=_set(e, "service")[0], ips=_set(e, "ips-sensor")[0], log=(_set(e, "logtraffic")[0] or ["utm"])[0], e=e))
    return out

def _admins(d):
    out = {}
    for e in _ents(d, "system admin"):
        ap, l = _set(e, "accprofile"); out[_nm(e)] = {"profile": ap[0] if ap else "", "line": l or e.line}
    return out

def _profiles(d):
    out = {}
    for e in _ents(d, "system accprofile"):
        out[_nm(e)] = {k: (_set(e, k)[0] or ["none"])[0] for k in ("sysgrp", "netgrp", "mntgrp", "admingrp")}; out[_nm(e)]["line"] = e.line
    return out

@rule("FNFG-FW-000085", "forti")
def inbound_services(c):
    ext = _external(c); ok = c.lst("approved_inbound_services")
    pol = [p for p in _policies(c.doc) if p["enabled"] and p["accept"] and {_lc(x) for x in p["src"]} & ext]
    svc = {}
    for p in pol:
        for s in (p["svc"] or ["(none)"]): svc.setdefault(s, []).append(p["line"])
    names = sorted(svc, key=str.lower); lines = [n for v in svc.values() for n in v]
    if not pol: return R("pass", "no enabled accept policy takes traffic from an external interface", [], [])
    if ok is None: return R("review", f"set the approved inbound services list; policies from external interfaces allow: {show(names)}", names, lines)
    bad = [s for s in names if not _in(s, ok)]
    return R("fail" if bad else "pass", f"services not approved: {show(bad)}" if bad else f"only approved services are allowed inbound: {show(names)}", names, [n for s in (bad or names) for n in svc[s]])

def _alerts(d):
    """-> (email, snmp, syslog) each [(what, line)]."""
    em, sn, sy = [], [], []
    for b in _blocks(d, "alertemail setting"):
        for k in ("mailto1", "mailto2", "mailto3"):
            v, l = _set(b, k)
            if v: em.append((f"alertemail {k}", l))
    for e in _ents(d, "system snmp community"):
        ev, l = _set(e, "events")
        hosts = [h for h in _walk(e) if h.text.startswith("edit ") and _set(h, "ip")[0]]
        if hosts: sn.append((f"snmp community trap host (events: {' '.join(ev) or 'default'})", hosts[0].line))
    for i in ("", "2", "3"):
        for b in _blocks(d, f"log syslogd{i} setting"):
            st, _l = _set(b, "status"); sv, l = _set(b, "server")
            if st and st[0] == "enable" and sv: sy.append((f"syslogd{i} {sv[0]}", l))
    return em, sn, sy

@rule("FNFG-FW-000105", "forti")
def audit_loss_alert(c):
    d = c.doc; em, sn, _sy = _alerts(d); hit, lines = [], []
    for b in _blocks(d, "alertemail setting"):
        du, l = _set(b, "local-disk-usage")
        if du and em: hit.append("alertemail with a recipient and a disk-usage threshold " + du[0]); lines += [l] + [n for _, n in em]
    for e in _ents(d, "system snmp community"):
        ev, l = _set(e, "events")
        if any(x in ("log-full", "faz-disconnect") for x in ev) and sn: hit.append("SNMP trap for " + ",".join(x for x in ev if x in ("log-full", "faz-disconnect"))); lines += [l]
    acts = {_nm(e): e for e in _ents(d, "system automation-action") if (_set(e, "action-type")[0] or [""])[0] in ("email", "slack-notification", "webhook", "alert")}
    trig = {_nm(e): e for e in _ents(d, "system automation-trigger") if re.search(r"disk|faz|fortianalyzer|log", _nm(e) + " " + " ".join(k.text for k in e.kids), re.I)}
    for s in _ents(d, "system automation-stitch"):
        t, l = _set(s, "trigger"); a, l2 = _set(s, "action")
        if t and a and t[0] in trig and a[0] in acts: hit.append(f"automation stitch {_nm(s)}"); lines += [l, l2]
    return R("pass" if hit else "fail", "audit-server loss or full disk raises an alert: " + show(hit) if hit else "no alert email with a disk threshold, SNMP trap (log-full or faz-disconnect) or automation stitch covers audit-server loss", hit, lines or [n for _, n in em + sn])

@rule("FNFG-FW-000150", "forti")
def threat_alert(c):
    d = c.doc; em, sn, sy = _alerts(d); pol = _policies(d)
    ips = [p for p in pol if p["enabled"] and p["accept"] and p["ips"] and p["log"] != "disable"]
    dest = em + sy + [x for x in sn]
    probs = [] if ips else ["no enabled accept policy has an IPS sensor with traffic logging on"]
    if not dest: probs.append("no syslog server, alert email or SNMP trap target is configured")
    return R("fail" if probs else "pass", "; ".join(probs) if probs else f"IPS events are logged on {len(ips)} policy(ies) and sent to {show(w for w, _ in dest)}",
             [f"policy {p['id']}: ips-sensor {p['ips'][0]}" for p in ips] + [w for w, _ in dest], [p["line"] for p in ips] + [n for _, n in dest])

def _holders(c, key, test):
    adm, prof = _admins(c.doc), _profiles(c.doc)
    cand = sorted((u for u, a in adm.items() if a["profile"] == "super_admin" or (a["profile"] in prof and test(prof[a["profile"]]))), key=str.lower)
    lines = [adm[u]["line"] for u in cand]; ok = c.lst(key)
    return cand, lines, ok

@rule("FGFW-ND-000035", "forti")
def full_access(c):
    cand, lines, ok = _holders(c, "authorized_full_access_admins", lambda p: False)
    if not cand: return R("pass", "no administrator holds the super_admin profile", [], [])
    if ok is None: return R("review", f"set the authorized full-access administrators list; super_admin holders: {show(cand)}", cand, lines)
    bad = [u for u in cand if not _in(u, ok)]
    return R("fail" if bad else "pass", f"super_admin held by an unauthorized account: {show(bad)}" if bad else f"only authorized accounts hold super_admin: {show(cand)}", cand, lines)

@rule("FNFG-FW-000155", "forti")
def packet_capture(c):
    cand, lines, ok = _holders(c, "authorized_full_access_admins", lambda p: p["sysgrp"] == "read-write" or p["netgrp"] == "read-write")
    if not cand: return R("pass", "no administrator can run CLI diagnostics (super_admin or system/network read-write)", [], [])
    if ok is None: return R("review", f"set the authorized full-access administrators list; accounts able to capture packets: {show(cand)}", cand, lines)
    bad = [u for u in cand if not _in(u, ok)]
    return R("fail" if bad else "pass", f"unauthorized accounts can capture packets: {show(bad)}" if bad else f"only authorized accounts can capture packets: {show(cand)}", cand, lines)

@rule("FGFW-ND-000190", "forti")
def maintenance(c):
    adm, prof = _admins(c.doc), _profiles(c.doc)
    used = sorted({a["profile"] for a in adm.values() if a["profile"] and (a["profile"] == "super_admin" or a["profile"] not in prof or prof[a["profile"]]["mntgrp"] == "read-write")}, key=str.lower)
    cand = [p for p in used if p == "super_admin" or (p in prof and prof[p]["mntgrp"] == "read-write")]
    lines = [prof[p]["line"] for p in cand if p in prof] + [a["line"] for a in adm.values() if a["profile"] == "super_admin"]; ok = c.lst("authorized_maintenance_roles")
    if not cand: return R("pass", "no admin profile in use grants maintenance", [], [])
    if ok is None: return R("review", f"set the authorized maintenance roles list; profiles in use that grant maintenance: {show(cand)}", cand, lines)
    bad = [p for p in cand if not _in(p, ok)]
    return R("fail" if bad else "pass", f"maintenance granted by unauthorized profiles: {show(bad)}" if bad else f"only authorized profiles grant maintenance: {show(cand)}", cand, lines)

@rule("FGFW-ND-000200", "forti")
def allowaccess(c):
    ok = c.lst("approved_mgmt_services"); seen = {}
    for e in _ents(c.doc, "system interface"):
        v, l = _set(e, "allowaccess")
        for s in v: seen.setdefault(s, []).append((f"{_nm(e)}: {s}", l))
    names = sorted(seen, key=str.lower); lines = [l for v in seen.values() for _, l in v]
    if not names: return R("pass", "no interface allows management access", [], [])
    if ok is None: return R("review", f"set the approved management services list; allowaccess in use: {show(names)}", names, lines)
    bad = [s for s in names if not _in(s, ok)]
    return R("fail" if bad else "pass", f"allowaccess not approved: {show(w for s in bad for w, _ in seen[s])}" if bad else f"only approved services on interfaces: {show(names)}", names, [l for s in (bad or names) for _, l in seen[s]])

@rule("FGFW-ND-000295", "forti")
def syslog_central(c):
    _e, _s, sy = _alerts(c.doc)
    return R("pass" if sy else "fail", f"log data goes to {show(w for w, _ in sy)}" if sy else "no syslogd setting has status enable and a server", [w for w, _ in sy], [n for _, n in sy])

def _t(s):
    try: return dt.datetime.strptime(str(s)[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except ValueError: return None

@rule("FGFW-ND-000185", "forti")
def backup_fresh(c):
    """MMIT capture records, not configuration: the last successful backup is within backup_max_age_days and the running config has not changed since it."""
    m = c.meta; mx = c.num("backup_max_age_days", 7)
    if not m: return R("review", "needs MMIT's capture history for this device; none was supplied. Attach the backup job history", [], [])
    ok_ts = []
    if m.get("pull_ok") and _t(m.get("last_pull")): ok_ts.append(("capture pull", m["last_pull"]))
    ok_ts += [("backup job", t) for t in m.get("jobs") or [] if _t(t)]
    ok_ts += [("stored version", t) for t in (m.get("versions") or [])[:1] if _t(t)]
    ctx = {"evaluated_at": m.get("now"), "records": {k: m.get(k) for k in ("last_pull", "pull_ok", "jobs", "versions", "live_differs") if m.get(k) is not None}}
    if not ok_ts: return R("review", "MMIT holds no successful backup record for this device (another tool may back it up); attach that tool's job history", [], [], ctx)
    last = max(ok_ts, key=lambda x: _t(x[1])); age = (_t(m["now"]) - _t(last[1])).total_seconds() / 86400
    found = [f"last successful backup {last[1]} ({last[0]})", f"limit {mx} days"]
    if age > mx: return R("fail", f"last successful backup {last[1]} ({last[0]}) is older than {mx} days", found, [], ctx)
    if m.get("live_differs"): return R("fail", f"the running configuration differs from the latest stored backup ({last[1]}); it changed after the last backup", found, [], ctx)
    return R("pass", f"last successful backup {last[1]} ({last[0]}) is within {mx} days and the configuration has not changed since", found, [], ctx)
