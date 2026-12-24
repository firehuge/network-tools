"""Network evidence proofs (B-10): turn "manual-style" network STIG rules into stored-config proofs with evidence artifacts and sign-off.

Reuses the Linux evidence model (app/compliance/linux_evidence.py: linux_evid_results / linux_evid_items, SHA-256 artifacts under DATA_DIR/evidence-linux, manifest
hash, sign-off with carry-forward, optional AI proposal, checklist + finding push) with domain='network'. Collection is read-only by construction: the evidence is the
config MMIT already backed up (cfg_versions) or just fetched; nothing is sent to a device.

Buckets (data/network_manual_rules.json, from the 151 manual-style rules of the network STIG audit):
  automatable   deterministic evaluator below -> pass / fail / n/a from the stored config; a rule whose evaluator cannot be certain returns review
                (e.g. "defaults are not shown", "a person must judge the geography of the NTP servers") and keeps its evidence for sign-off
  ai-assisted   the relevant config stanza is collected as evidence and the rule waits for a human sign-off ("review"); the optional AI second opinion
                (off by default, customer-chosen endpoint, shared linux_ai_* settings) is shown beside the evidence and is never final
  truly-manual  stanza collected, then "attest": a person attests with a note and an optional uploaded file
"Organization-defined" numbers come from PARAMS (defaults from the STIG text); a global admin can change them on /network-evidence."""
from __future__ import annotations
import json, os, re, hashlib
import xml.etree.ElementTree as ET
from ..safe_xml import safe_fromstring as _safe_xml_fromstring
from ..db import q, ex, now
from .redact import redact_config

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "p4", "data", "network_manual_rules.json")
PARAMS = {   # key: (default, label)
    "asa_f5_idle_max_min": (5, "ASA / F5 management idle timeout, minutes (maximum)"),
    "backup_max_age_days": (7, "Last successful backup, days (maximum age)"),
    "f5_max_clients": (10, "F5 Configuration Utility max HTTP connections"),
    "ike_lifetime_max_min": (480, "IPsec phase 1 lifetime, minutes (maximum)"),
    "junos_idle_max_min": (10, "Junos login class idle timeout, minutes (maximum)"),
    "max_mgmt_sessions": (5, "Concurrent management sessions (maximum)"),
    "max_vpn_sessions": (3, "Concurrent VPN sessions per gateway (maximum)"),
    "min_log_buffer": (16384, "Logging buffer size, bytes (minimum)"),
    "min_log_file_mb": (20, "Local log file size, MB (minimum)"),
    "min_rollbacks": (5, "Junos configuration rollbacks kept (minimum)"),
    "pan_session_idle_max_min": (15, "PAN-OS session idle timeout, minutes (maximum)"),
    "ssh_conn_limit": (4, "SSH connection limit (maximum)"),
}
PLATFORMS = ("asa", "f5", "forti", "ios", "junos", "pan")   # alphabetical
STIG_PLATFORM = (("Cisco_ASA", "asa"), ("Cisco_IOS_XE", "ios"), ("F5_BIG-IP", "f5"), ("Fortinet", "forti"), ("Juniper_SRX", "junos"), ("Palo_Alto", "pan"))

def params(asset=None):
    """Limits the network checks compare against. Order: an explicit organisation setting (net_param:<key>, set on the Linux/Network evidence page), then the compliance profile
    in force for the device (asset, system, org, platform), whose baseline equals MMIT's defaults, so nothing changes until a profile is assigned. asset: id or dict."""
    out = {}
    try: from ..p4 import profiles as _pf
    except Exception: _pf = None
    for k, (d, _l) in PARAMS.items():
        v = (q("SELECT v FROM settings WHERE k=?", (f"net_param:{k}",), one=True) or {}).get("v")
        try: out[k] = int(v) if v not in (None, "") else None
        except ValueError: out[k] = None
        if out[k] is None:
            try: pv = _pf.param(asset, k, d)[0] if _pf else d
            except Exception: pv = d
            out[k] = pv if isinstance(pv, int) and not isinstance(pv, bool) else d
    return out

_rules = None
def rules():
    global _rules
    if _rules is None:
        _rules = json.load(open(DATA))
        for r in _rules:
            r["platform"] = next((p for pre, p in STIG_PLATFORM if r["stig"].startswith(pre)), None)
    return _rules

def inventory():
    """Per rule: metadata plus the plan bucket the app runs (auto / ai / manual)."""
    out = []
    for r in rules():
        has = r["rule_id"] in EVAL.get(r["platform"], {})
        out.append(dict(r, plan_bucket="auto" if r["bucket"] == "automatable" and has else "manual" if r["bucket"] == "truly-manual" else "ai", implemented=has))
    return out

# ---------------- platform + text helpers ----------------
def platform_of(asset, cfg):
    s = cfg or ""
    if "<config" in s[:3000] and ("<devices>" in s or "<entry name=" in s): return "pan"
    if re.search(r"^config (system|firewall|log) ", s, re.M): return "forti"
    if re.search(r"^set (system|security|interfaces|protocols) ", s, re.M) or "## Last commit" in s[:500]: return "junos"
    if re.search(r"ASA Version|^names$|^same-security-traffic", s, re.M): return "asa"
    if re.search(r"^(ltm|sys|net|apm|auth) \S+.*\{", s, re.M): return "f5"
    if re.search(r"^hostname \S+", s, re.M) and re.search(r"^interface ", s, re.M): return "ios"
    v = " ".join(str((asset or {}).get(k) or "") for k in ("vendor", "model", "os_version")).lower()
    return "pan" if "palo" in v else "forti" if "forti" in v else "junos" if re.search(r"juniper|junos|srx", v) else "f5" if re.search(r"\bf5\b|big-?ip", v) else "asa" if "asa" in v else "ios" if "cisco" in v else None

def _grep(t, rx, n=40):
    out = [l.strip() for l in t.replace("\r\n", "\n").split("\n") if re.search(rx, l, re.I)]
    return out[:n]

def _ind_blocks(t, hdr_rx):
    """IOS/ASA style: a header at column 0, body = following indented lines. -> [(header, [body lines])]"""
    out, cur = [], None
    for l in t.replace("\r\n", "\n").split("\n"):
        if l and not l[0].isspace() and l.strip() not in ("!", "exit"):
            cur = (l.strip(), []) if re.search(hdr_rx, l, re.I) else None
            if cur: out.append(cur)
        elif cur is not None and l.strip() and l.strip() != "!": cur[1].append(l.strip())
    return out

def _forti_block(t, hdr):
    lines = t.replace("\r\n", "\n").split("\n"); out = []
    for i, l in enumerate(lines):
        if l.strip().lower() == hdr.lower():
            depth, body = 1, []
            for m in lines[i + 1:]:
                s = m.strip()
                if s.startswith("config "): depth += 1
                elif s == "end":
                    depth -= 1
                    if depth == 0: break
                body.append(s)
            out.append(body)
    return out

def _brace_blocks(t, hdr_rx):
    """F5 tmsh: 'sys httpd {' ... matching '}' -> [(header, body)]"""
    out = []
    for m in re.finditer(r"^(" + hdr_rx + r")[^\n]*\{\s*$", t, re.M | re.I):
        depth, i = 1, m.end()
        while i < len(t) and depth:
            depth += (t[i] == "{") - (t[i] == "}"); i += 1
        out.append((m.group(1).strip(), t[m.end():i - 1]))
    return out

def _junos(t):
    from ..p4.junos_harden import active_lines
    return active_lines(t)

def _pan(t):
    s = t[t.find("<"):] if "<" in t else ""
    if re.search(r"<!DOCTYPE|<!ENTITY", s): raise ValueError("DTD not accepted")
    s = re.sub(r"^#.*$", "", s, flags=re.M)
    return _safe_xml_fromstring(s)

def _members(el, path):
    return [m.text.strip() for m in el.findall(path) if m.text]

def _x(el, n=3000): return redact_config(ET.tostring(el, encoding="unicode")[:n])

R = lambda v, why, ex_="": (v, why, ex_)
def _ex(lines): return "\n".join(lines) if lines else "(no matching configuration lines)"

# ---------------- evaluators: fn(cfg, params) -> (verdict, reason, excerpt) ----------------
MAIL_OK = ("emergencies", "alerts", "critical", "errors", "0", "1", "2", "3")
MAIL_WARN = MAIL_OK + ("warnings", "4")

def asa_two_syslog(t, p):
    h = _grep(t, r"^\s*logging (host|trap|list)\b")
    n = len(_grep(t, r"^\s*logging host \S+ \S+"))
    return R("pass" if n >= 2 else "fail", f"{n} syslog server(s) configured; at least two are required", _ex(h))
def asa_vpn_alert(t, p):
    n = len(_grep(t, r"^\s*logging host \S+ \S+")); trap = _grep(t, r"^\s*logging (trap|list)\b")
    return R("pass" if n and trap else "fail", f"{n} syslog server(s); trap level/list {'set' if trap else 'missing'}", _ex(_grep(t, r"^\s*logging (host|trap|list)\b")))
def _asa_mail(t, levels):
    m = re.search(r"^\s*logging mail (\S+)", t, re.M | re.I); return bool(m and m.group(1).lower() in levels), bool(re.search(r"^\s*logging recipient-address \S+", t, re.M | re.I)), bool(re.search(r"^\s*smtp-server \S+", t, re.M | re.I))
def asa_hostdown(t, p):
    ok, rcp, smtp = _asa_mail(t, MAIL_OK); hd = bool(re.search(r"^\s*logging permit-hostdown", t, re.M | re.I)); miss = [n for n, b in (("logging permit-hostdown", hd), ("logging mail at errors or higher", ok), ("logging recipient-address", rcp), ("smtp-server", smtp)) if not b]
    return R("pass" if not miss else "fail", "all settings present" if not miss else "missing: " + ", ".join(miss), _ex(_grep(t, r"^\s*(logging (host|mail|recipient-address|permit-hostdown|from-address)|smtp-server)\b")))
def asa_threat_mail(t, p):
    if re.search(r"^mode multiple", t, re.M | re.I): return R("na", "multiple-context mode: threat detection is not used with a separate IDPS", "mode multiple")
    ok, rcp, smtp = _asa_mail(t, MAIL_WARN); b = bool(re.search(r"^\s*threat-detection basic-threat", t, re.M)); s = bool(re.search(r"^\s*threat-detection scanning-threat", t, re.M))
    miss = [n for n, x in (("threat-detection basic-threat", b), ("threat-detection scanning-threat", s), ("logging mail at warnings or higher", ok), ("logging recipient-address", rcp)) if not x]
    return R("pass" if not miss else "fail", "all settings present" if not miss else "missing: " + ", ".join(miss), _ex(_grep(t, r"^\s*(threat-detection (basic|scanning)-threat|logging (mail|recipient-address)|smtp-server)\b")))
def asa_quota(t, p):
    m = re.search(r"^\s*quota management-session (\d+)", t, re.M | re.I)
    if not m: return R("review", "no explicit quota in the running-config; the default (5) is only visible with 'show running-config all'", "(quota management-session not present)")
    n = int(m.group(1)); return R("pass" if 0 < n <= p["max_mgmt_sessions"] else "fail", f"quota management-session {n}; organization limit {p['max_mgmt_sessions']}", m.group(0).strip())
def asa_admin_log(t, p):
    en = bool(re.search(r"^\s*logging enable\b", t, re.M | re.I)); dst = _grep(t, r"^\s*logging (buffered|host|trap)\b")
    return R("pass" if en and dst else "fail", f"logging {'enabled' if en else 'not enabled'}; {len(dst)} destination/level setting(s)", _ex(_grep(t, r"^\s*logging (enable|buffered|host|trap)\b")))
def asa_storage(t, p):
    ex_ = _grep(t, r"^\s*logging (buffer-size|buffered|flash-\S+)\b"); bs = re.search(r"^\s*logging buffer-size (\d+)", t, re.M | re.I); fm = re.search(r"^\s*logging flash-maximum-allocation (\d+)", t, re.M | re.I)
    if bs and int(bs.group(1)) >= p["min_log_buffer"] or fm: return R("pass", "audit storage capacity set explicitly", _ex(ex_))
    return R("fail", f"no explicit log buffer of at least {p['min_log_buffer']} bytes or flash allocation", _ex(ex_))
def asa_vpn_filter(t, p):
    gps = [(h, b) for h, b in _ind_blocks(t, r"^group-policy \S+ attributes") if "DfltGrpPolicy" not in h]
    if not gps: return R("na", "no VPN group policy besides the default", "(none)")
    bad, ex_ = [], []
    for h, b in gps:
        f = next((re.match(r"vpn-filter value (\S+)", l) for l in b if l.startswith("vpn-filter value")), None)
        acl = f.group(1) if f else None
        if not acl or not re.search(rf"^access-list {re.escape(acl)} ", t, re.M): bad.append(h.split()[1])
        ex_.append(h + (f"  vpn-filter value {acl}" if acl else "  (no vpn-filter)"))
    return R("pass" if not bad else "fail", "every VPN group policy has a vpn-filter ACL" if not bad else "no vpn-filter ACL: " + ", ".join(bad), "\n".join(ex_))

def ios_sessions(t, p):
    v = _ind_blocks(t, r"^line vty")
    if not v: return R("review", "no 'line vty' stanza in the stored config", "(none)")
    lim = []
    for h, b in v:
        m = next((re.match(r"session-limit (\d+)", l) for l in b if l.startswith("session-limit")), None); lim.append((h, int(m.group(1)) if m else None))
    bad = [h for h, n in lim if n is None or n > p["max_mgmt_sessions"]]
    return R("pass" if not bad else "fail", "every vty stanza limits sessions to %d or fewer" % p["max_mgmt_sessions"] if not bad else "no session-limit (or above %d): %s" % (p["max_mgmt_sessions"], ", ".join(bad)), "\n".join(f"{h}: session-limit {n}" for h, n in lim))
def ios_logbuf(t, p):
    m = re.search(r"^logging buffered (\d+)", t, re.M | re.I); ex_ = _grep(t, r"^logging (buffered|host|trap)\b")
    if m and int(m.group(1)) >= p["min_log_buffer"]: return R("pass", f"logging buffer {m.group(1)} bytes", _ex(ex_))
    return R("fail", "no logging buffer size of at least %d bytes" % p["min_log_buffer"], _ex(ex_))
def ios_acl(t, p):
    ap = re.findall(r"^\s*ip(?:v6)? (?:access-group|traffic-filter) (\S+) (?:in|out)", t, re.M | re.I)
    defd = [n for n in ap if re.search(rf"^ip(v6)? access-list (\w+ )?{re.escape(n)}\s*$|^access-list {re.escape(n)} ", t, re.M | re.I)]
    return R("pass" if defd else "fail", f"{len(defd)} interface ACL application(s) with a defined ACL", _ex(_grep(t, r"^\s*(ip(v6)? (access-group|traffic-filter|access-list)\b)")))
def ios_copp(t, p):
    cp = _ind_blocks(t, r"^control-plane")
    pol = None
    for h, b in cp:
        for l in b:
            m = re.match(r"service-policy input (\S+)", l)
            if m: pol = m.group(1)
    body = next((b for h, b in _ind_blocks(t, rf"^policy-map {re.escape(pol)}$")), []) if pol else []
    ok = bool(pol) and any(l.startswith("class") for l in body) and any(re.match(r"police\b", l) for l in body)
    ex_ = _grep(t, r"^(control-plane|\s*service-policy input|policy-map|\s*class |\s*police)")
    return R("pass" if ok else "fail", f"control-plane service-policy {pol or 'missing'}{'' if ok or not pol else ' (policy-map has no classes with police)'}", _ex(ex_))

def forti_logfile(t, p):
    b = _forti_block(t, "config log disk setting")
    m = next((re.match(r"set max-log-file-size (\d+)", l) for blk in b for l in blk if l.startswith("set max-log-file-size")), None)
    ex_ = [l for blk in b for l in blk if re.match(r"set (status|max-log-file-size|diskfull)", l)]
    if m and int(m.group(1)) >= p["min_log_file_mb"]: return R("pass", f"max-log-file-size {m.group(1)} MB", _ex(["config log disk setting"] + ex_))
    return R("fail", "max-log-file-size %s" % (f"{m.group(1)} MB is below {p['min_log_file_mb']}" if m else "is not set"), _ex(["config log disk setting"] + ex_))
def forti_sessions(t, p):
    g = [l for blk in _forti_block(t, "config system global") for l in blk]
    conc = any(l == "set admin-concurrent disable" for l in g); m = next((re.match(r"set admin-login-max (\d+)", l) for l in g if l.startswith("set admin-login-max")), None)
    ok = conc and m and int(m.group(1)) <= p["max_mgmt_sessions"]
    return R("pass" if ok else "fail", f"admin-concurrent {'disable' if conc else 'not disabled'}; admin-login-max {m.group(1) if m else 'not set'} (limit {p['max_mgmt_sessions']})", _ex([l for l in g if re.match(r"set admin-(concurrent|login-max)", l)]))
def forti_dos(t, p):
    ents, ex_ = 0, []
    for hdr in ("config firewall DoS-policy", "config firewall DoS-policy6"):
        for b in _forti_block(t, hdr):
            ents += sum(1 for l in b if l.startswith("edit ")); ex_ += [hdr] + [l for l in b if re.match(r"(edit|set (status|interface|srcaddr))", l)]
    off = [l for l in ex_ if l == "set status disable"]
    return R("pass" if ents and not off else "fail", f"{ents} DoS policy entr{'y' if ents == 1 else 'ies'}{'; one is disabled' if off else ''}", _ex(ex_))

def jun_rollbacks(t, p):
    L = _junos(t); m = next((re.match(r"system max-configuration-rollbacks (\d+)", l) for l in L if l.startswith("system max-configuration-rollbacks")), None)
    return R("pass" if m and int(m.group(1)) >= p["min_rollbacks"] else "fail", "max-configuration-rollbacks %s (minimum %d)" % (m.group(1) if m else "not set", p["min_rollbacks"]), _ex([l for l in L if l.startswith("system max-configuration-rollbacks")]))
def jun_keepalive(t, p):
    L = [l for l in _junos(t) if l.startswith("system services ssh")]
    c = any("client-alive-count-max" in l for l in L); i = any("client-alive-interval" in l for l in L)
    return R("pass" if c and i else "fail", f"client-alive-count-max {'set' if c else 'missing'}; client-alive-interval {'set' if i else 'missing'}", _ex([l for l in L if "client-alive" in l]))
def jun_sshlimit(t, p):
    L = _junos(t); m = next((re.search(r"system services ssh connection-limit (\d+)", l) for l in L if "ssh connection-limit" in l), None)
    return R("pass" if m and int(m.group(1)) <= p["ssh_conn_limit"] else "fail", "ssh connection-limit %s (maximum %d)" % (m.group(1) if m else "not set", p["ssh_conn_limit"]), _ex([l for l in L if "ssh connection-limit" in l or "ssh rate-limit" in l]))
def jun_logsize(t, p):
    L = [l for l in _junos(t) if l.startswith("system syslog file ")]; files = sorted({l.split()[3] for l in L})
    if not files: return R("review", "no local syslog files configured", "(none)")
    bad = [f for f in files if not any(l.startswith(f"system syslog file {f} archive size ") for l in L)]
    return R("pass" if not bad else "fail", "every local log file has an archive size" if not bad else "no archive size: " + ", ".join(bad), _ex([l for l in L if "archive" in l]))
def jun_ikelimit(t, p):
    L = _junos(t); dyn = sorted({l.split()[3] for l in L if re.match(r"security ike gateway \S+ dynamic ", l)})
    if not dyn: return R("na", "no dynamic (remote-access) IKE gateway", "(none)")
    bad = []
    for g in dyn:
        m = next((re.search(r"connections-limit (\d+)", l) for l in L if l.startswith(f"security ike gateway {g} ") and "connections-limit" in l), None)
        if not m or int(m.group(1)) > p["max_vpn_sessions"]: bad.append(g)
    return R("pass" if not bad else "fail", "every dynamic IKE gateway limits connections to %d or fewer" % p["max_vpn_sessions"] if not bad else "no (or too high) connections-limit: " + ", ".join(bad), _ex([l for l in L if "connections-limit" in l]))
def _jun_profiles(L):
    prof = {}
    for l in L:
        m = re.match(r"access profile (\S+) authentication-order (\S+)", l)
        if m: prof.setdefault(m.group(1), []).append(m.group(2))
    return prof
def jun_ldap(t, p, pki=False):
    L = _junos(t)
    if not any(re.match(r"security ike gateway \S+ dynamic ", l) for l in L): return R("na", "no dynamic (remote-access) IKE gateway", "(none)")
    pf = _jun_profiles(L); used = {l.split()[-1] for l in L if re.match(r"security ike gateway \S+ aaa access-profile \S+", l)} or set(pf)
    bad = [n for n in used if not pf.get(n) or pf[n][0] != "ldap" or "password" in pf[n]]
    ex_ = [l for l in L if "access profile" in l and "authentication-order" in l or "aaa access-profile" in l]
    if bad or not used: return R("fail", "access profile(s) without LDAP first / with password order: " + (", ".join(bad) or "none defined"), _ex(ex_))
    return R("review" if pki else "pass", "LDAP is first and password is not in the authentication order" + ("; whether the LDAP server authenticates with PKI must be confirmed by a person" if pki else ""), _ex(ex_))
def jun_ldap_pki(t, p): return jun_ldap(t, p, True)

def _pan_profiles(root):
    BLOCK = {"reset-client", "reset-server", "reset-both", "drop", "block-ip", "drop-packet"}; strong = set()
    for e in root.findall(".//profiles/vulnerability/entry"):
        bucketstat = set()
        for r in e.findall("./rules/entry"):
            act = r.find("action"); a = (list(act)[0].tag if act is not None and len(act) else "").lower(); sev = set(_members(r, "severity/member"))
            if a in BLOCK: bucketstat |= {"critical", "high", "medium", "low", "informational"} if "any" in sev else sev
        if {"critical", "high", "medium"} <= bucketstat: strong.add(e.get("name"))
    return strong
def _pan_allow(root):
    groups = {g.get("name"): g for g in root.findall(".//profile-group/entry")}; out = []
    for r in root.findall(".//security/rules/entry"):
        if (r.findtext("disabled") or "").lower() == "yes" or (r.findtext("action") or "allow").lower() != "allow": continue
        ps = r.find("profile-setting"); vuln, virus = set(), set()
        if ps is not None:
            vuln |= set(_members(ps, "profiles/vulnerability/member")); virus |= set(_members(ps, "profiles/virus/member"))
            for gname in _members(ps, "group/member"):
                g = groups.get(gname)
                if g is not None: vuln |= set(_members(g, "vulnerability/member")); virus |= set(_members(g, "virus/member"))
        out.append((r, set(_members(r, "application/member")), vuln, virus))
    return out
def pan_wmi(t, p):
    root = _pan(t); e = root.findall(".//enable-probing")
    on = [x for x in e if (x.text or "").strip().lower() == "yes"]
    return R("review" if on else "pass", "WMI probing is enabled; confirm User-ID needs it" if on else "WMI probing is not enabled", "\n".join(_x(x) for x in e) or "(enable-probing not present)")
def pan_vuln(t, p):
    root = _pan(t); strong = _pan_profiles(root); allow = _pan_allow(root)
    if not root.findall(".//profiles/vulnerability/entry"): return R("fail", "no Vulnerability Protection profile is configured", "(none)")
    if not strong: return R("fail", "no Vulnerability Protection profile blocks critical, high and medium threats", "profiles: " + ", ".join(e.get("name") for e in root.findall(".//profiles/vulnerability/entry")))
    bad = [r.get("name") for r, a, v, vi in allow if not (v & strong)]
    return R("pass" if allow and not bad else "fail" if allow else "na", ("%d allow rule(s) lack a blocking vulnerability profile: %s" % (len(bad), ", ".join(bad[:8]))) if bad else ("every allow rule uses a blocking profile" if allow else "no allow rules"), "strong profiles: " + ", ".join(sorted(strong)) + "\nallow rules: " + str(len(allow)))
def _pan_app(app):
    def f(t, p):
        root = _pan(t); strong = _pan_profiles(root); hit = [(r, v, vi) for r, a, v, vi in _pan_allow(root) if (app in a or "any" in a)]
        if not hit: return R("na", f"no allow rule matches the {app} application", "(none)")
        bad = [r.get("name") for r, v, vi in hit if not (vi and (v & strong or v))]
        return R("pass" if not bad else "fail", ("rules without antivirus and vulnerability profiles: " + ", ".join(bad[:8])) if bad else "all matching rules carry antivirus and vulnerability profiles", "matching rules: " + ", ".join(r.get("name") for r, v, vi in hit[:12]))
    return f
def pan_ntp(t, p):
    root = _pan(t); a = root.findtext(".//ntp-servers/primary-ntp-server/ntp-server-address"); b = root.findtext(".//ntp-servers/secondary-ntp-server/ntp-server-address")
    ex_ = f"primary: {a or '(none)'}\nsecondary: {b or '(none)'}"
    if not (a and b): return R("fail", "primary and secondary NTP servers are both required", ex_)
    return R("review", "two NTP servers are configured; a person confirms they are in different geographic regions", ex_)
def pan_central_auth(t, p):
    root = _pan(t); found = []
    for kind in ("radius", "ldap", "kerberos", "tacplus"):
        for e in root.findall(f".//server-profile/{kind}/entry"):
            if e.findall(".//server/entry") or e.findall(".//server/member") or e.find("server") is not None: found.append(f"{kind}:{e.get('name')}")
    ap = [e.get("name") for e in root.findall(".//authentication-profile/entry")]
    return R("pass" if found and ap else "fail", f"{len(found)} central server profile(s), {len(ap)} authentication profile(s)", "\n".join(found + ["auth profile: " + a for a in ap]) or "(none)")
def pan_replay(t, p):
    root = _pan(t); k = [e.get("name") for e in root.findall(".//server-profile/kerberos/entry")]; c = [e.get("name") for e in root.findall(".//certificate-profile/entry")]; s = [e.get("name") for e in root.findall(".//server-profile/saml-idp/entry")]
    if not (k or c or s): return R("fail", "no Kerberos, certificate or SAML profile for replay-resistant administrator authentication", "(none)")
    return R("review", "replay-resistant method(s) exist; a person confirms they are bound to the privileged administrator accounts", "kerberos: %s\ncertificate-profile: %s\nsaml: %s" % (k, c, s))
def pan_netflow(t, p):
    root = _pan(t); prof = [e.get("name") for e in root.findall(".//server-profile/netflow/entry")]; bound = [e for e in root.findall(".//netflow-profile") if (e.text or "").strip() not in ("", "None")]
    return R("pass" if prof and bound else "fail", f"{len(prof)} NetFlow server profile(s); {len(bound)} interface(s) use one", "profiles: %s" % prof)

def f5_httpd(t, p):
    b = _brace_blocks(t, r"sys httpd"); m = next((re.search(r"max-clients (\d+)", body) for h, body in b if "max-clients" in body), None)
    if not m: return R("review", "max-clients not shown in the stored configuration (defaults are only listed with all-properties)", _ex([h for h, _ in b]))
    return R("pass" if int(m.group(1)) <= p["f5_max_clients"] else "fail", f"max-clients {m.group(1)} (maximum {p['f5_max_clients']})", f"sys httpd max-clients {m.group(1)}")
def f5_ike(t, p):
    b = _brace_blocks(t, r"net ipsec ike-peer \S+")
    if not b: return R("na", "no IPsec IKE peer configured", "(none)")
    bad, ex_ = [], []
    for h, body in b:
        m = re.search(r"lifetime (\d+)", body); ex_.append(f"{h}: lifetime {m.group(1) if m else 'not shown'}")
        if not m or int(m.group(1)) > p["ike_lifetime_max_min"]: bad.append(h.split()[-1])
    return R("pass" if not bad else "fail", "every IKE peer renegotiates within %d minutes" % p["ike_lifetime_max_min"] if not bad else "lifetime missing or too long: " + ", ".join(bad), "\n".join(ex_))
def _f5_ap(attr, limit_key, limit_default):
    def f(t, p):
        b = _brace_blocks(t, r"apm profile access \S+")
        if not b: return R("na", "no APM access profile (not an access control intermediary)", "(none)")
        lim = limit_default; bad, miss, ex_ = [], [], []
        for h, body in b:
            m = re.search(attr + r" (\d+)", body); ex_.append(f"{h}: {attr} {m.group(1) if m else 'not shown'}")
            if not m: miss.append(h.split()[-1])
            elif int(m.group(1)) > lim: bad.append(h.split()[-1])
        if bad: return R("fail", f"{attr} above {lim}: " + ", ".join(bad), "\n".join(ex_))
        if miss: return R("review", f"{attr} not shown for: " + ", ".join(miss), "\n".join(ex_))
        return R("pass", f"{attr} is {lim} or less on every access profile", "\n".join(ex_))
    return f

SNMP_RULE = "IOSXE-SNMP-COMMUNITY"
EVAL = {
    "asa": {"CASA-FW-000030": asa_vpn_filter, "CASA-FW-000210": asa_hostdown, "CASA-FW-000300": asa_threat_mail, "CASA-ND-000010": asa_quota,
            "CASA-ND-000210": asa_admin_log, "CASA-ND-000920": asa_storage, "CASA-ND-001410": asa_two_syslog, "CASA-VN-000090": asa_vpn_alert},
    "f5": {"F5BI-AP-300001": _f5_ap("max-concurrent-users", "u", 1), "F5BI-AP-300164": _f5_ap("max-in-progress-sessions", "i", 10), "F5BI-DM-300001": f5_httpd, "F5BI-VN-300025": f5_ike},
    "forti": {"FGFW-ND-000105": forti_logfile, "FGFW-ND-000290": forti_dos, "FGFW-ND-000300": forti_sessions},
    "ios": {"CISC-ND-000010": ios_sessions, "CISC-ND-000980": ios_logbuf, "CISC-RT-000010": ios_acl, "CISC-RT-000120": ios_copp},
    "junos": {"JUSX-DM-000056": jun_logsize, "JUSX-DM-000087": jun_rollbacks, "JUSX-DM-000157": jun_keepalive, "JUSX-DM-000163": jun_sshlimit,
              "JUSX-VN-000001": jun_ikelimit, "JUSX-VN-000018": jun_ldap, "JUSX-VN-000019": jun_ldap_pki},
    "pan": {"PANW-AG-000036": pan_wmi, "PANW-AG-000080": pan_vuln, "PANW-AG-000081": pan_vuln, "PANW-AG-000105": pan_vuln, "PANW-AG-000111": pan_netflow,
            "PANW-AG-000147": _pan_app("smtp"), "PANW-AG-000148": _pan_app("ftp"), "PANW-AG-000149": _pan_app("web-browsing"),
            "PANW-NM-000051": pan_replay, "PANW-NM-000100": pan_ntp, "PANW-NM-000136": pan_central_auth},
}

# ---------------- evidence stanzas for the rules that need a person ----------------
TOPIC_RX = {
    "ACCT": r"^\s*(username|login user|local-user|user |admin|set system login|role|privilege|<entry name=.*admin)",
    "AUDITFAIL": r"logging|syslog|audit|log-|snmp-server (host|enable traps)|threat-detection",
    "AUDITREC": r"logging|syslog|audit|log-|accounting|aaa",
    "AUDITPROT": r"logging|syslog|audit|role|privilege|login class",
    "BACKUP": r"archive|backup|rollback|\bucs\b|schedule|kron|config-save|auto-install",
    "CERT": r"crypto pki|certificate|trustpoint|ca-|ocsp|crl|pki",
    "DOS": r"dos|zone-protection|flood|rate-limit|police|control-plane|screen|anomaly|syn-cookie|rpf|reverse-path",
    "FIPSCRYPTO": r"fips|crypto|cipher|ike|ipsec|hash|dh-group|encryption|strong-crypto|ssh (version|server)|tls",
    "FWPOLICY": r"access-list|access-group|rulebase|firewall policy|security policy|security/rules|security-policy|policy-statement|filter|zone",
    "IDLE": r"exec-timeout|idle|timeout|session-limit|admintimeout|client-alive|keepalive|max-sessions|connection-limit",
    "MFA": r"radius|tacacs|ldap|kerberos|saml|certificate|aaa|2fa|otp|authentication-order|access profile",
    "MGMTACL": r"access-class|permitted-ip|trusthost|allowaccess|management|ssh|http (server|secure)|telnet|login-profile|host-inbound-traffic",
    "OTHER": r"hostname|version|clock|ntp|banner|snmp",
    "ROUTING": r"^\s*router |bgp|ospf|eigrp|pim|msdp|spanning|dhcp snooping|rpf|neighbor|ldp|mpls|route-map|prefix-list|passive-interface|ip verify",
    "SYSLOG": r"logging|syslog|log-forward|remote-log",
    "TELNETHTTP": r"telnet|http|ftp|transport input|allowaccess|disable-|service-port|tftp|ssh|snmp-server",
    "THREAT": r"threat|vulnerability|spyware|antivirus|virus|ips|idp|profile|url-filter|wildfire|inspect",
    "VPN": r"crypto|ike|ipsec|vpn|tunnel|isakmp|group-policy|transform|lifetime|dpd",
}
def stanza(topic, text, n=70):
    rx = TOPIC_RX.get(topic) or TOPIC_RX["OTHER"]
    out = _grep(text, rx, n)
    return redact_config("\n".join(out)) if out else "(no matching lines in the stored configuration)"

# ---------------- run ----------------
# MMIT connector checks that are not part of the 151 manual-style STIG rules but use the same evidence, checklist and finding path.
# Plain-text SNMP community strings: DISA IOS XE Router/Switch NDM CISC-ND-001130 (V-215841 / V-220552, authenticate SNMP with a FIPS HMAC) and
# CISC-ND-001140 (V-215842 / V-220553, encrypt SNMP with a FIPS algorithm); NIST 800-53 IA-5, SC-8, CM-6.
_COMM = re.compile(r"^snmp-server\s+community\s+(?:[067]\s+)?(\S+)(.*)$", re.I | re.M)
def ios_snmp_community(t, p):
    coms = []
    for m in _COMM.finditer(t.replace("\r\n", "\n")):
        rest = m.group(2); rw = bool(re.search(r"(?:^|\s)RW(?:\s|$)", rest, re.I)); coms.append((rw, m.group(0).strip()))
    v3 = _grep(t, r"^snmp-server (?:group \S+ v3|user \S+ \S+ v3)")
    ex_ = "\n".join([c for _, c in coms] + v3) or "(no 'snmp-server community' lines in the stored configuration)"
    if not coms: return R("pass", "no plain-text SNMP community string is configured" + (" (SNMPv3 is configured)" if v3 else ""), ex_)
    rw = sum(1 for r, _ in coms if r)
    return R("fail", f"{len(coms)} plain-text SNMP community string(s) configured" + (f", {rw} with RW (read-write) access" if rw else "") +
             ("; SNMPv3 is also configured, but the community strings still allow unauthenticated, unencrypted SNMPv1/v2c access" if v3 else "; SNMPv3 is not configured") +
             ". Community strings are sent in clear text. Use SNMPv3 with authentication and privacy (authPriv) and remove the communities (DISA IOS XE NDM CISC-ND-001130 / CISC-ND-001140; NIST IA-5, SC-8, CM-6).", ex_)

EVAL["ios"][SNMP_RULE] = ios_snmp_community
CONNECTOR_RULES = {"ios": [dict(stig="Cisco_IOS_XE_Router_NDM", rule_id=SNMP_RULE, v_id="V-215842", severity="high", nist="IA-5;SC-8;CM-6", bucket="automatable", topic="SNMP",
                                title="Plain-text SNMP community strings must not be configured; use SNMPv3 (DISA IOS XE NDM CISC-ND-001130, CISC-ND-001140)", platform="ios", mmit=True,
                                also=["CISC-ND-001130", "CISC-ND-001140", "V-215841", "V-220552", "V-220553"])]}

def _meta_for(asset, platform):
    t = (asset.get("type") or "").lower()
    for r in rules():
        if r["platform"] != platform: continue
        if platform == "ios" and (("Switch" in r["stig"]) != ("switch" in t)): continue
        yield r
    for r in CONNECTOR_RULES.get(platform, []): yield r

def evaluate_rule(r, platform, cfg, p):
    """-> (verdict, reason, bucket, excerpt)  verdict in pass|fail|na|review|attest"""
    fn = EVAL.get(platform, {}).get(r["rule_id"]) if r["bucket"] == "automatable" else None
    if fn:
        try: v, why, ex_ = fn(cfg, p)
        except Exception as e: return "review", f"evaluator could not read the stored configuration ({type(e).__name__})", "auto", stanza(r["topic"], cfg)
        return v, why, "auto", redact_config(ex_)
    ex_ = stanza(r["topic"], cfg)
    if r["bucket"] == "truly-manual": return "attest", "evidence collected; a person attests (needs knowledge MMIT cannot read from the device)", "manual", ex_
    return "review", ("no automated check for this vendor yet; " if r["bucket"] == "automatable" else "") + "stanza collected; a person signs off (optional AI second opinion beside it)", "ai", ex_

def run_asset(asset_id, cfg, version_id=None, job_id=None, source="stored config", only_rules=None):
    """Evaluate every network rule of the asset's platform against cfg; one result row (with artifacts) per rule whose evidence or verdict changed.
    -> {'platform':..., 'n':..., 'changed':..., 'verdicts': {...}}"""
    from . import linux_evidence as le
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    if not a: return None
    platform = platform_of(a, cfg)
    if not platform or not (cfg or "").strip(): return {"platform": platform, "n": 0, "changed": 0, "verdicts": {}}
    p = params(a); sha = hashlib.sha256((cfg or "").encode()).hexdigest(); vlabel = f"{source} {('#%s ' % version_id) if version_id else ''}sha256 {sha[:12]}".strip()
    n = ch = 0; vs = {}; b64 = _B64(a, platform, cfg, version_id, p)
    for r in _meta_for(a, platform):
        if only_rules and r["rule_id"] not in only_rules: continue
        prop = None
        if b64.handles(r):
            v, why, bucket, outs, prop = b64.run(r, vlabel); n += 1
            last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND domain='network' ORDER BY id DESC LIMIT 1", (asset_id, r["rule_id"]), one=True)
            if not source.startswith("re-audit") and last and last["bucket"] == "b64" and last["verdict"] == v and b64.key(outs) and b64.key(outs) == b64.key_of(last):
                vs[v] = vs.get(v, 0) + 1; continue   # same decision on a newer backup (an explicit past-backup re-audit always writes)
        else:
            v, why, bucket, ex_ = evaluate_rule(r, platform, cfg, p); n += 1
            outs = {"config-excerpt": (0, ex_, f"read-only excerpt of {vlabel}")}
        man = le.manifest(outs); last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND domain='network' ORDER BY id DESC LIMIT 1", (asset_id, r["rule_id"]), one=True)
        vs[v] = vs.get(v, 0) + 1
        if last and last["manifest_sha"] == man and last["verdict"] == v and last["reason"] == why: continue
        ai = le.ai_assess(dict(id=r["rule_id"]), r["title"], why, {"config-excerpt": (0, ex_)}, ctrl=(None, r["rule_id"], [r["rule_id"], r["v_id"]])) if v == "review" and bucket == "ai" else None
        rid = le.store_result(asset_id, job_id, r["rule_id"], f"NET-{r['topic']}" if bucket != "auto" else f"NET-{r['rule_id']}", bucket, v, why, outs,
                              dict(title=r["title"], severity={"high": "High", "medium": "Medium", "low": "Low"}.get(r["severity"].lower(), "Medium"), ctrl_ids=[r["rule_id"], r["v_id"]] + list(r.get("also") or []), fw_id=None),
                              ai=ai, domain="network", proposal=prop)
        le.apply_result(rid, who="network-evidence"); ch += 1
    try: le.reset_scanner_status(asset_id)   # B-64-owned STIG rows stay needs review until signed
    except Exception: pass
    return {"platform": platform, "n": n, "changed": ch, "verdicts": vs}

class _B64:
    """B-64: the AI-assisted rules that now have deterministic code. One parse per run; each result is a proposal that a person e-signs."""
    def __init__(self, a, platform, cfg, version_id, p):
        from . import cfgevidence as cev
        self.cev, self.a, self.platform, self.p = cev, a, platform, p
        if not any(cev.handles(r["rule_id"], platform) for r in rules() if r["platform"] == platform): self.doc = None; self.err = "no deterministic rules for this platform"; return
        v = q("SELECT id, ts, sha FROM cfg_versions WHERE id=? AND asset_id=?", (version_id, a["id"]), one=True) if version_id else None
        self.doc, self.err = cev.parse(cfg, platform, artifact_id=f"cfg_versions:{v['id']}" if v else None, collected_at=(v or {}).get("ts"),
                                       source_kind="backup" if v else "live", raw_sha=(v or {}).get("sha") or None)
        self.lists = cev.list_values(a); self.profile = _profile_of(a)
        self.meta = _capture_meta(a, cfg, version_id) if platform == "forti" else None
    def handles(self, r): return r["bucket"] == "ai-assisted" and self.cev.handles(r["rule_id"], self.platform)
    def key(self, outs):
        try: return self.cev.decision_key(json.loads(outs["b64-record"][1]))
        except Exception: return None
    def key_of(self, row):
        it = q("SELECT path FROM linux_evid_items WHERE result_id=? AND op='b64-record' ORDER BY id DESC LIMIT 1", (row["id"],), one=True)
        try: return self.cev.decision_key(json.loads(open(it["path"], encoding="utf-8").read())) if it else None
        except Exception: return None
    def run(self, r, vlabel):
        cev = self.cev
        if self.doc is None:
            why = f"error/insufficient: {self.err}; not scored"
            outs = {"config-excerpt": (0, f"# {r['rule_id']}: the configuration could not be parsed ({self.err})", f"read-only excerpt of {vlabel}")}
            return "review", why, "b64", outs, None
        rec = cev.evaluate(r["rule_id"], self.doc, self.p, self.lists, self.a["id"], self.profile, self.meta)
        prop = rec["signoff"]["proposed_verdict"]
        why = (f"Proposed {prop.upper()} (rule:{cev.PACK}, sign to confirm): " if prop else "Needs review: " if rec["verdict"] == "review" else "error/insufficient, not scored: ") + rec["reason"]
        outs = {"config-excerpt": (0, cev.excerpt(rec), f"read-only cited lines of {vlabel}"), "b64-record": (0, cev.dumps(rec), f"Deterministic result ({cev.PACK})")}
        return "review", why[:900], "b64", outs, prop

def _capture_meta(a, cfg, version_id):
    """MMIT's own capture records for the device (read-only), for the backup-freshness rule: last pull and its status, stored version times, backup-job successes."""
    from ..db import now as _now
    try:
        t = q("SELECT last_pull, last_status FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True) or {}
        vers = [x["ts"] for x in q("SELECT ts FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 20", (a["id"],))]
        jobs = [x["last_success"] for x in q("SELECT last_success FROM backup_jobs WHERE asset_id=? AND last_success IS NOT NULL", (a["id"],))]
        m = {"now": _now(), "last_pull": t.get("last_pull"), "pull_ok": bool(re.match(r"(new version|checked)", t.get("last_status") or "")), "versions": vers, "jobs": sorted(jobs, reverse=True)[:5]}
        if not version_id and vers:   # a live pull: has the running config changed since the newest stored backup?
            from ..p4 import netcfg
            last = q("SELECT sha FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (a["id"],), one=True)
            m["live_differs"] = hashlib.sha256(netcfg.normalize(cfg).encode()).hexdigest() != last["sha"]
        return m
    except Exception:
        return None

def _profile_of(a):
    try:
        from ..p4 import profiles as _pf
        for kind, sid in _pf._chain(a):
            x = _pf.active(kind, sid)
            if x: return x["profile_id"]
    except Exception: pass
    return "baseline"

def on_config(asset_id, body, version_id=None, source="config backup"):
    """netcfg hook: a new stored config version arrived."""
    try: return run_asset(asset_id, body, version_id, None, source)
    except Exception: return None
