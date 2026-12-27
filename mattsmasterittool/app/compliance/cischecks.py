"""CIS check registry: deterministic checks bound to an exact imported benchmark (framework key + version + recommendation number).

Each check reads only the configuration MMIT already collected (plus labelled read-only supplements such as the license list),
never the benchmark text, and returns one of:
  MATCH / MISMATCH / MISSING   — decided from config
  NA                           — not applicable (feature unlicensed or not configured), with the reason
  EVIDENCE                     — facts collected for a human decision (semi checks never auto-pass)
  INSUFFICIENT                 — the collected config cannot answer (never scored)

Modes:
  config — the check decides the status (MATCH → Not a Finding, MISMATCH/MISSING → Open, NA → N/A)
  semi   — definite failures open the item; otherwise evidence only, an ISSO attests
  human  — nothing on the device can answer; the attestation workflow carries it
"""
from __future__ import annotations
import ipaddress
import re
import xml.etree.ElementTree as ET
from ..safe_xml import safe_fromstring as _safe_xml_fromstring
from dataclasses import dataclass, field
from typing import Callable, Optional

MATCH, MISMATCH, MISSING, NA, EVIDENCE, INSUFFICIENT = "MATCH", "MISMATCH", "MISSING", "NA", "EVIDENCE", "INSUFFICIENT"

@dataclass(frozen=True)
class Outcome:
    result: str
    expected: str
    lines: tuple = ()

@dataclass(frozen=True)
class Check:
    ctrl_id: str
    mode: str                      # config | semi | human
    fn: Optional[Callable] = None  # facts -> Outcome
    expiry_days: int = 365         # attestation lifetime for semi/human items
    collectors: tuple = ()         # evidence plan ids (compliance.collect)
    evidence: str = ""             # what a reviewer must attach (semi/human)

def _o(res, exp, lines=()):
    return Outcome(res, exp, tuple(str(x)[:300] for x in list(lines)[:12]))

# ----------------------------------------------------------------------------------------------------------------- FortiOS
class Forti:
    """FortiOS `show full-configuration` → tree. Node = {'set': {k: v}, 'config': {name: node}, 'edit': {name: node}}."""
    def __init__(self, cfg: str):
        self.root = self._new(); self.licenses = None; self.version = ""
        m = re.search(r"#config-version=[A-Z0-9]+-(\d+)\.(\d+)\.(\d+)", cfg or "")
        if m: self.version = f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}"
        stack = [("root", self.root)]
        for raw in (cfg or "").splitlines():
            s = raw.strip()
            if s.startswith("# MMIT_LICENSES "):
                self.licenses = {k: v for k, v in (x.split("=", 1) for x in s[16:].split() if "=" in x)}
                continue
            if not s or s.startswith("#"): continue
            top = stack[-1][1]
            if s.startswith("config "):
                n = top["config"].setdefault(s[7:].strip(), self._new()); stack.append(("config", n))
            elif s.startswith("edit "):
                n = top["edit"].setdefault(self._unq(s[5:].strip()), self._new()); stack.append(("edit", n))
            elif s == "next":
                if stack[-1][0] == "edit": stack.pop()
            elif s == "end":
                if stack[-1][0] == "edit": stack.pop()
                if len(stack) > 1: stack.pop()
            elif s.startswith("set "):
                k, _, v = s[4:].partition(" "); top["set"][k] = v.strip()
            elif s.startswith("unset "):
                top["set"].pop(s[6:].strip(), None)

    @staticmethod
    def _new(): return {"set": {}, "config": {}, "edit": {}}
    @staticmethod
    def _unq(v): return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v
    @staticmethod
    def vals(v):
        return [x[1:-1] if x.startswith('"') else x for x in re.findall(r'"[^"]*"|\S+', v or "")]

    def nodes(self, path):
        """All nodes for a top-level config path (also inside `config vdom` / `config global`)."""
        out = []
        if path in self.root["config"]: out.append(self.root["config"][path])
        for wrap in ("vdom", "global"):
            w = self.root["config"].get(wrap)
            if not w: continue
            if path in w["config"]: out.append(w["config"][path])
            for e in w["edit"].values():
                if path in e["config"]: out.append(e["config"][path])
        return out
    def has(self, path): return bool(self.nodes(path))
    def get(self, path, key, default=None):
        for n in self.nodes(path):
            if key in n["set"]: return n["set"][key]
        return default
    def entries(self, path):
        out = {}
        for n in self.nodes(path): out.update(n["edit"])
        return out
    def accept_policies(self):
        return {k: e for k, e in self.entries("firewall policy").items()
                if e["set"].get("action", "deny") == "accept" and e["set"].get("status", "enable") != "disable"}
    def admin_view_restricted(self):
        """FortiOS shows read-only profiles only their own admin entry and empty accprofile/api-user blocks (live 61E 7.4.9).
        Built-in access profiles always exist, so an empty accprofile block means the admin objects are hidden."""
        return self.has("system accprofile") and not self.entries("system accprofile")
    def licensed(self, *names):
        """True/False from the read-only license supplement; None when not collected."""
        if self.licenses is None: return None
        return any(self.licenses.get(n) in ("valid", "licensed", "registered") for n in names)

def _f_need(f: Forti, path):
    return None if f.has(path) else _o(INSUFFICIENT, f"`config {path}` collected", [f"`config {path}` not in the collected configuration"])

def _f_setting(path, key, ok, expected, *, missing_default=None):
    def fn(f: Forti):
        if not f.has(path): return _o(INSUFFICIENT, expected, [f"`config {path}` not in the collected configuration"])
        v = f.get(path, key, missing_default)
        if v is None: return _o(MISSING, expected, [f"config {path}: `{key}` not set"])
        return _o(MATCH if ok(v) else MISMATCH, expected, [f"config {path}: set {key} {v}"])
    return fn

def _f_policies_need(key, label):
    def fn(f: Forti):
        if not f.has("firewall policy"): return _o(INSUFFICIENT, label, ["`config firewall policy` not collected"])
        pol = f.accept_policies()
        if not pol: return _o(NA, label, ["no enabled accept policies"])
        bad = [k for k, e in pol.items() if not _ref(e["set"].get(key)) or e["set"].get("utm-status", "disable") != "enable"]
        return _o(MISMATCH if bad else MATCH, f"every enabled accept policy sets {key}",
                  [f"{len(pol) - len(bad)}/{len(pol)} accept policies set {key}"] + ([f"missing on policy id(s): {', '.join(bad[:40])}"] if bad else []))
    return fn

def _ref(v):
    """Profile reference value, or '' when unset (full-configuration prints empty refs as "" or '')."""
    v = (v or "").strip()
    return "" if v in ('""', "''") else Forti._unq(v)

def _f_used_profiles(f: Forti, key):
    """Profiles of one kind referenced by enabled accept policies with UTM on."""
    return {_ref(e["set"].get(key)) for e in f.accept_policies().values() if _ref(e["set"].get(key)) and e["set"].get("utm-status", "disable") == "enable"}

def fgt_intrazone(f):
    if not f.has("system zone"): return _o(NA, "zones set intrazone deny", ["no zones configured"])
    z = f.entries("system zone")
    if not z: return _o(NA, "zones set intrazone deny", ["no zones configured"])
    bad = [k for k, e in z.items() if e["set"].get("intrazone", "deny") == "allow"]
    return _o(MISMATCH if bad else MATCH, "every zone sets intrazone deny", [f"{len(z)} zone(s)"] + ([f"intrazone allow: {', '.join(bad)}"] if bad else []))

MGMT_SVCS = {"http", "https", "ssh", "telnet", "snmp", "fgfm", "radius-acct", "probe-response", "fabric", "ftm", "speed-test"}
def fgt_wan_mgmt(f):
    if not f.has("system interface"): return _o(INSUFFICIENT, "no management services on WAN-role interfaces", ["`config system interface` not collected"])
    wan = {k: e for k, e in f.entries("system interface").items() if e["set"].get("role") == "wan"}
    if not wan: return _o(NA, "no management services on WAN-role interfaces", ["no interface has role wan"])
    bad = [f"{k}: {' '.join(sorted(set(Forti.vals(e['set'].get('allowaccess', ''))) & MGMT_SVCS))}" for k, e in wan.items()
           if set(Forti.vals(e["set"].get("allowaccess", ""))) & MGMT_SVCS]
    return _o(MISMATCH if bad else MATCH, "WAN-role interfaces allow no management services (ping only)", [f"{len(wan)} WAN-role interface(s)"] + bad)

def fgt_ntp(f):
    if not f.has("system ntp"): return _o(INSUFFICIENT, "NTP sync enabled with servers", ["`config system ntp` not collected"])
    if f.get("system ntp", "ntpsync", "disable") != "enable": return _o(MISMATCH, "set ntpsync enable", [f"ntpsync {f.get('system ntp', 'ntpsync', 'disable')}"])
    t = f.get("system ntp", "type", "fortiguard")
    srv = [e["set"].get("server") for n in f.nodes("system ntp") for sub in [n["config"].get("ntpserver")] if sub for e in sub["edit"].values()]
    if t == "custom" and not srv: return _o(MISSING, "custom NTP servers configured", ["type custom, no ntpserver entries"])
    return _o(MATCH, "NTP sync enabled with servers", [f"ntpsync enable, type {t}" + (f", {len(srv)} server(s)" if srv else "")])

def fgt_firmware(f):
    return _o(EVIDENCE, "running FortiOS is the vendor-recommended release", [f"running FortiOS {f.version or 'unknown'}; compare with the FortiGuard recommended release (Lifecycle page)"])

def fgt_snmp_hosts(f):
    users = f.entries("system snmp user")
    if not users: return _o(NA, "SNMPv3 users restrict hosts", ["no SNMPv3 users"])
    bad = [k for k, e in users.items() if e["set"].get("queries", "enable") == "enable" and Forti.vals(e["set"].get("notify-hosts", "")) in ([], [str(ipaddress.IPv4Address(0))])]
    lines = [f"{len(users)} SNMPv3 user(s)"] + [f"{k}: queries {e['set'].get('queries', 'enable')}, notify-hosts {e['set'].get('notify-hosts', '-')}" for k, e in users.items()]
    return _o(MISMATCH if bad else EVIDENCE, "SNMPv3 users limited to trusted hosts", lines)

def _f_trusted(e):
    hosts = [e["set"].get(f"trusthost{i}") for i in range(1, 11)]
    return any(h and not re.match(r"^0\.0\.0\.0\s+0\.0\.0\.0$", h.strip()) for h in hosts)
HIDDEN = "admin objects hidden from the collecting account (read-only profiles see only their own admin entry); use a collector account that can read system admin, or attest"
def fgt_trusthosts(f):
    if f.admin_view_restricted(): return _o(INSUFFICIENT, "every admin has trusted hosts", [HIDDEN])
    adm = f.entries("system admin"); api = f.entries("system api-user")
    if not adm: return _o(INSUFFICIENT, "every admin has trusted hosts", ["`config system admin` not collected"])
    bad = [f"admin {k}" for k, e in adm.items() if not _f_trusted(e)]
    for k, e in api.items():
        th = [x["set"].get("ipv4-trusthost") for sub in [e["config"].get("trusthost")] if sub for x in sub["edit"].values()]
        if not th or any(re.match(r"^0\.0\.0\.0\s+0\.0\.0\.0$", (t or "").strip()) for t in th): bad.append(f"api-user {k}")
    return _o(MISMATCH if bad else MATCH, "every admin and API user restricts trusted hosts",
              [f"{len(adm)} admin(s), {len(api)} API user(s)"] + ([f"no trusted host: {', '.join(bad)}"] if bad else []))

def fgt_profiles(f):
    if f.admin_view_restricted(): return _o(EVIDENCE, "each admin has the right access profile", [HIDDEN])
    adm = f.entries("system admin")
    return _o(EVIDENCE, "each admin has the right access profile", [f"{k}: accprofile {e['set'].get('accprofile', '-')}" for k, e in adm.items()])

def fgt_unused(f):
    return _o(EVIDENCE, "unused policies reviewed", [f"{len(f.entries('firewall policy'))} policies; hit counts / last used come from the policy-usage evidence collector"])

def fgt_app_highrisk(f):
    used = _f_used_profiles(f, "application-list")
    if not used: return _o(MISSING, "application control blocks P2P (2) and Proxy (6) categories", ["no accept policy uses an application list"])
    good = []
    for name, e in f.entries("application list").items():
        if name not in used: continue
        ents = e["config"].get("entries")
        blocked = set()
        for x in (ents["edit"].values() if ents else []):
            if x["set"].get("action", "block") == "block": blocked |= set(Forti.vals(x["set"].get("category", "")))
        if {"2", "6"} <= blocked: good.append(name)
    return _o(MATCH if good else MISMATCH, "an application list in use blocks P2P (2) and Proxy (6)", [f"lists in use: {', '.join(sorted(used))}", f"compliant: {', '.join(good) or 'none'}"])

def fgt_app_log(f):
    used = _f_used_profiles(f, "application-list")
    if not used: return _o(MISSING, "application control logs all traffic", ["no accept policy uses an application list"])
    bad = []
    for name, e in f.entries("application list").items():
        if name not in used: continue
        ents = e["config"].get("entries")
        if e["set"].get("other-application-log", "disable") != "enable" or e["set"].get("unknown-application-log", "disable") != "enable" or \
           any(x["set"].get("log", "enable") == "disable" for x in (ents["edit"].values() if ents else [])):
            bad.append(name)
    return _o(MISMATCH if bad else MATCH, "application lists in use log other/unknown apps and every entry", [f"lists in use: {', '.join(sorted(used))}"] + ([f"not logging everything: {', '.join(bad)}"] if bad else []))

def fgt_syslog_enc(f):
    if not f.has("log syslogd setting"): return _o(INSUFFICIENT, "syslog transmission encrypted", ["`config log syslogd setting` not collected"])
    if f.get("log syslogd setting", "status", "disable") != "enable": return _o(NA, "syslog transmission encrypted", ["remote syslog disabled"])
    enc = f.get("log syslogd setting", "enc-algorithm", "disable"); mode = f.get("log syslogd setting", "mode", "udp")
    return _o(MATCH if enc in ("high", "high-medium") and mode == "reliable" else MISMATCH, "syslog mode reliable + enc-algorithm high/high-medium", [f"mode {mode}, enc-algorithm {enc}"])

def fgt_faz_enc(f):
    if not f.has("log fortianalyzer setting"): return _o(INSUFFICIENT, "FortiAnalyzer logging encrypted", ["`config log fortianalyzer setting` not collected"])
    if f.get("log fortianalyzer setting", "status", "disable") != "enable": return _o(NA, "FortiAnalyzer logging encrypted", ["FortiAnalyzer logging disabled"])
    enc = f.get("log fortianalyzer setting", "enc-algorithm", "high")
    return _o(MATCH if enc in ("high", "high-medium") else MISMATCH, "enc-algorithm high/high-medium", [f"enc-algorithm {enc}"])

def fgt_no_default_admin(f):
    if f.admin_view_restricted(): return _o(INSUFFICIENT, "no admin named admin", [HIDDEN])
    adm = f.entries("system admin")
    if not adm: return _o(INSUFFICIENT, "no admin named admin", ["`config system admin` not collected"])
    return _o(MISMATCH if "admin" in adm else MATCH, "default `admin` account removed", [f"admins: {len(adm)}" + ("; `admin` present" if "admin" in adm else "")])

def fgt_localin(f):
    e = f.entries("firewall local-in-policy")
    return _o(MATCH if e else MISSING, "local-in policies configured", [f"{len(e)} local-in polic(ies)"])

def fgt_vpatch(f):
    e = f.entries("firewall local-in-policy")
    if not e: return _o(MISSING, "virtual patching on a local-in policy", ["no local-in policies"])
    on = [k for k, x in e.items() if x["set"].get("virtual-patch") == "enable"]
    return _o(MATCH if on else MISMATCH, "a local-in policy sets virtual-patch enable", [f"{len(on)}/{len(e)} local-in policies with virtual patching"])

def fgt_admin_ports(f):
    if not f.has("system global"): return _o(INSUFFICIENT, "admin ports changed", ["`config system global` not collected"])
    sp, ssh = f.get("system global", "admin-sport", "443"), f.get("system global", "admin-ssh-port", "22")
    return _o(MISMATCH if sp == "443" or ssh == "22" else MATCH, "admin-sport != 443 and admin-ssh-port != 22", [f"admin-sport {sp}, admin-ssh-port {ssh}"])

def _f_ha(f): return f.get("system ha", "mode", "standalone")
def fgt_ha(f):
    if not f.has("system ha"): return _o(INSUFFICIENT, "HA configured", ["`config system ha` not collected"])
    return _o(MISMATCH if _f_ha(f) == "standalone" else MATCH, "HA mode a-p or a-a", [f"mode {_f_ha(f)}"])
def _f_ha_sub(key, ok, exp):
    def fn(f):
        if not f.has("system ha"): return _o(INSUFFICIENT, exp, ["`config system ha` not collected"])
        if _f_ha(f) == "standalone": return _o(NA, exp, ["HA not configured (mode standalone; see 2.5.1)"])
        v = f.get("system ha", key, "")
        return _o(MATCH if ok(v) else MISMATCH, exp, [f"{key} {v or '(unset)'}"])
    return fn

def fgt_no_all_service(f):
    pol = f.accept_policies()
    if not f.has("firewall policy"): return _o(INSUFFICIENT, "no accept policy uses service ALL", ["`config firewall policy` not collected"])
    bad = [k for k, e in pol.items() if "ALL" in Forti.vals(e["set"].get("service", ""))]
    return _o(MISMATCH if bad else MATCH, "no accept policy uses service ALL", [f"{len(pol)} accept policies"] + ([f"service ALL on policy id(s): {', '.join(bad[:40])}"] if bad else []))

ISDB_BAD = re.compile(r"Tor|Malicious|Scanner|Botnet|Phishing|Proxy-Proxy\.Server", re.I)
def fgt_isdb_deny(f):
    if not f.has("firewall policy"): return _o(INSUFFICIENT, "deny policy for Tor/malicious/scanner ISDB", ["`config firewall policy` not collected"])
    hits = [k for k, e in f.entries("firewall policy").items() if e["set"].get("action", "deny") == "deny" and e["set"].get("status", "enable") != "disable" and
            any(ISDB_BAD.search(e["set"].get(x, "")) for x in ("internet-service-name", "internet-service-src-name"))]
    return _o(MATCH if hits else MISSING, "a deny policy uses ISDB Tor/malicious/scanner objects", [f"deny ISDB policy id(s): {', '.join(hits) or 'none'}"])

def fgt_policy_log(f):
    if not f.has("firewall policy"): return _o(INSUFFICIENT, "logging on all policies", ["`config firewall policy` not collected"])
    pol = f.accept_policies()
    bad = [k for k, e in pol.items() if e["set"].get("logtraffic", "utm") == "disable"]
    return _o(MISMATCH if bad else MATCH, "every accept policy logs (logtraffic all/utm)", [f"{len(pol)} accept policies"] + ([f"logtraffic disable on id(s): {', '.join(bad[:40])}"] if bad else []))

def _f_profiles_in_use(path, key, pred, exp, *, lic=None):
    def fn(f):
        if lic and f.licensed(*lic) is False: return _o(NA, exp, [f"not licensed ({'/'.join(lic)})"])
        used = _f_used_profiles(f, key)
        if not used: return _o(MISSING, exp, [f"no accept policy uses a {key}"])
        prof = f.entries(path)
        good = [n for n in used if n in prof and pred(prof[n])]
        return _o(MATCH if len(good) == len(used) else MISMATCH, exp, [f"{key} in use: {', '.join(sorted(used))}", f"compliant: {', '.join(sorted(good)) or 'none'}"])
    return fn

def _f_any_sub(node, sub, key, val):
    s = node["config"].get(sub)
    if s and s["set"].get(key) == val: return True
    return False

def fgt_web_filter(f):
    used = _f_used_profiles(f, "webfilter-profile")
    return _o(MATCH if used else MISSING, "a web filter profile is applied to accept policies", [f"web filter profiles in use: {', '.join(sorted(used)) or 'none'}"])

def fgt_sslvpn_cert(f):
    if not f.has("vpn ssl settings"): return _o(NA, "trusted certificate on the SSL-VPN portal", ["SSL-VPN not configured"])
    c = Forti._unq(f.get("vpn ssl settings", "servercert", "Fortinet_Factory"))
    if c in ("Fortinet_Factory", "self-sign", "Fortinet_SSL"): return _o(MISMATCH, "CA-signed SSL-VPN certificate", [f"servercert {c} (factory/self-signed)"])
    return _o(EVIDENCE, "CA-signed SSL-VPN certificate", [f"servercert {c}; reviewer confirms the issuing CA is trusted"])

def fgt_sslvpn_tls(f):
    if not f.has("vpn ssl settings"): return _o(NA, "SSL-VPN TLS 1.2+", ["SSL-VPN not configured"])
    v = f.get("vpn ssl settings", "ssl-min-proto-ver", "tls1-2")
    return _o(MATCH if v in ("tls1-2", "tls1-3") else MISMATCH, "ssl-min-proto-ver tls1-2 or tls1-3", [f"ssl-min-proto-ver {v}"])

def fgt_central_log(f):
    on = [p for p in ("log syslogd setting", "log fortianalyzer setting", "log fortianalyzer-cloud setting") if f.get(p, "status") == "enable"]
    return _o(MATCH if on else MISSING, "logs sent to syslog or FortiAnalyzer", [f"enabled: {', '.join(on) or 'none'}"])

def fgt_dns(f):
    if not f.has("system dns"): return _o(INSUFFICIENT, "DNS servers configured", ["`config system dns` not collected"])
    p = f.get("system dns", "primary", str(ipaddress.IPv4Address(0)))
    return _o(MATCH if p and p != str(ipaddress.IPv4Address(0)) else MISSING, "primary DNS set", [f"primary {p}"])

FGT_CIS_101 = {c.ctrl_id: c for c in [
    Check("1.1", "config", fgt_dns),
    Check("1.2", "config", fgt_intrazone),
    Check("1.3", "config", fgt_wan_mgmt),
    Check("2.1.4", "config", fgt_ntp, collectors=("FGT-EV-NTP",)),
    Check("2.1.6", "semi", fgt_firmware, expiry_days=90, collectors=("FGT-EV-FIRMWARE", "FGT-EV-LICENSE"), evidence="Running version vs vendor-recommended release; upgrade ticket if behind"),
    Check("2.1.11", "config", _f_setting("system global", "gui-cdn-usage", lambda v: v == "enable", "set gui-cdn-usage enable")),
    Check("2.1.12", "config", _f_setting("system global", "log-single-cpu-high", lambda v: v == "enable", "set log-single-cpu-high enable", missing_default="disable")),
    Check("2.1.13", "config", _f_setting("system global", "gui-display-hostname", lambda v: v == "disable", "set gui-display-hostname disable", missing_default="disable")),
    Check("2.3.2", "semi", fgt_snmp_hosts, evidence="SNMP manager inventory showing each SNMPv3 host is authorised"),
    Check("2.4.1", "config", fgt_no_default_admin),
    Check("2.4.2", "config", fgt_trusthosts),
    Check("2.4.3", "semi", fgt_profiles, expiry_days=180, collectors=("FGT-EV-ADMINS",), evidence="Admin roster with owner, role and approved access profile"),
    Check("2.4.6", "config", fgt_localin),
    Check("2.4.7", "config", fgt_admin_ports),
    Check("2.4.8", "config", fgt_vpatch),
    Check("2.5.1", "config", fgt_ha),
    Check("2.5.2", "config", _f_ha_sub("monitor", lambda v: bool(v.strip()), "HA monitor interfaces set")),
    Check("2.5.3", "config", _f_ha_sub("ha-mgmt-status", lambda v: v == "enable", "set ha-mgmt-status enable")),
    Check("2.5.4", "config", _f_ha_sub("group-id", lambda v: v.strip() not in ("", "0"), "HA group-id set (non-zero)")),
    Check("3.1", "semi", fgt_unused, expiry_days=90, collectors=("FGT-EV-POLICY-USAGE",), evidence="Policy review record: zero-hit policies kept/removed with reason"),
    Check("3.2", "config", fgt_no_all_service),
    Check("3.3", "config", fgt_isdb_deny),
    Check("3.4", "config", fgt_policy_log),
    Check("4.1.1", "config", collectors=("FGT-EV-LICENSE",), fn=_f_profiles_in_use("ips sensor", "ips-sensor", lambda e: e["set"].get("scan-botnet-connections") == "block", "IPS sensors in use set scan-botnet-connections block", lic=("ips",))),
    Check("4.1.2", "config", _f_policies_need("ips-sensor", "IPS sensor on every accept policy")),
    Check("4.2.2", "config", _f_policies_need("av-profile", "antivirus profile on every accept policy")),
    Check("4.2.3", "config", collectors=("FGT-EV-LICENSE",), fn=_f_profiles_in_use("antivirus profile", "av-profile", lambda e: any(_f_any_sub(e, p, "outbreak-prevention", "block") for p in ("http", "ftp", "imap", "pop3", "smtp", "smb")), "AV profiles in use block via outbreak prevention", lic=("antivirus",))),
    Check("4.2.4", "config", _f_setting("antivirus settings", "machine-learning-detection", lambda v: v == "enable", "set machine-learning-detection enable")),
    Check("4.2.5", "config", _f_setting("antivirus settings", "grayware", lambda v: v == "enable", "set grayware enable")),
    Check("4.3.1", "config", _f_profiles_in_use("dnsfilter profile", "dnsfilter-profile", lambda e: e["set"].get("block-botnet") == "enable", "DNS filter profiles in use set block-botnet enable")),
    Check("4.3.2", "config", _f_profiles_in_use("dnsfilter profile", "dnsfilter-profile", lambda e: e["set"].get("log-all-domain") == "enable", "DNS filter profiles in use set log-all-domain enable")),
    Check("4.3.3", "config", _f_policies_need("dnsfilter-profile", "DNS filter profile on every accept policy")),
    Check("4.4.1", "config", fgt_web_filter),
    Check("4.5.1", "config", fgt_app_highrisk),
    Check("4.5.2", "config", _f_profiles_in_use("application list", "application-list", lambda e: e["set"].get("enforce-default-app-port") == "enable", "application lists in use set enforce-default-app-port enable")),
    Check("4.5.3", "config", fgt_app_log),
    Check("4.5.4", "config", _f_policies_need("application-list", "application control on every accept policy")),
    Check("5.2.1.1", "config", _f_setting("system csf", "status", lambda v: v == "enable", "set status enable (Security Fabric)", missing_default="disable")),
    Check("6.1.1", "semi", fgt_sslvpn_cert, evidence="Certificate chain to a trusted CA"),
    Check("6.1.2", "config", fgt_sslvpn_tls),
    Check("7.1.1", "config", _f_setting("log eventfilter", "event", lambda v: v == "enable", "set event enable", missing_default="enable")),
    Check("7.2.1", "config", fgt_central_log),
    Check("7.3.1", "config", fgt_faz_enc),
    Check("7.3.2", "config", fgt_syslog_enc),
    Check("7.3.3", "config", fgt_syslog_enc),
]}

# ----------------------------------------------------------------------------------------------------------------- PAN-OS
UNTRUST = re.compile(r"untrust|outside|internet|wan|extern|isp|public|dmz-out", re.I)
PAN_PREDEF_SECURE = {"virus": {"strict"}, "spyware": {"strict"}, "vulnerability": {"strict"}, "url-filtering": set(), "wildfire-analysis": {"default"}, "data-filtering": set()}

class Pan:
    def __init__(self, cfg: str):
        self.licenses = None; self.version = ""; self.root = None
        text = cfg or ""
        main, _, sup = text.partition("\n# MMIT_SUPPLEMENT pan-licenses\n")
        m = re.search(r"<sw-version>([\d.]+)", text)
        if m: self.version = m.group(1)
        body = "\n".join(l for l in main.splitlines() if not l.startswith("#"))
        i = body.find("<")
        try:
            r = _safe_xml_fromstring(body[i:]) if i >= 0 else None
        except ET.ParseError:
            r = None
        if r is not None:
            self.root = r if r.tag == "config" else next(r.iter("config"), None)
            if self.root is not None and not self.version: self.version = self.root.get("detail-version") or self.root.get("version") or ""
        if sup.strip():
            try:
                lr = _safe_xml_fromstring(sup.strip()[sup.strip().find("<"):])
                self.licenses = {}
                for e in lr.iter("entry"):
                    feat = (e.findtext("feature") or "").strip()
                    if feat: self.licenses[feat] = (e.findtext("expired") or "no").strip() != "yes"
            except ET.ParseError:
                self.licenses = None

    def ok(self): return self.root is not None
    def all(self, path):
        """Every element matching a relative path anywhere (local, template-pushed and device-group-pushed sections)."""
        return self.root.findall(".//" + path) if self.root is not None else []
    def first(self, path):
        x = self.all(path); return x[0] if x else None
    def text(self, path, default=None):
        e = self.first(path); return (e.text or "").strip() if e is not None and e.text else default
    def entries(self, path): return [e for p in self.all(path) for e in p.findall("entry")]
    def licensed(self, *needles):
        if self.licenses is None: return None
        return any(v and any(n.lower() in k.lower() for n in needles) for k, v in self.licenses.items())
    def zones(self): return {e.get("name"): e for e in self.entries("zone")}
    def untrusted(self):
        z = [n for n in self.zones() if UNTRUST.search(n or "")]
        return set(z)
    def sec_rules(self):
        out = []
        for rb in ("rulebase", "pre-rulebase", "post-rulebase"):
            for e in self.entries(f"{rb}/security/rules"): out.append(e)
        return out
    def allow_rules(self, internet=False):
        rules = [r for r in self.sec_rules() if (r.findtext("action") or "allow") == "allow" and (r.findtext("disabled") or "no") != "yes"]
        if internet:
            un = self.untrusted()
            if un: rules = [r for r in rules if {m.text for m in r.findall("to/member")} & (un | {"any"})]
        return rules
    def groups(self): return {e.get("name"): e for e in self.entries("profile-group")}
    def rule_profiles(self, r, kind):
        names = [m.text for m in r.findall(f"profile-setting/profiles/{kind}/member")]
        g = self.groups()
        for gm in r.findall("profile-setting/group/member"):
            ge = g.get(gm.text)
            if ge is not None: names += [m.text for m in ge.findall(f"{kind}/member")]
            elif gm.text == "default": names.append("default")
        return [n for n in names if n and n != "none"]
    def profiles(self, kind): return {e.get("name"): e for e in self.entries(f"profiles/{kind}")}

def _p(path_desc, fn):
    def wrap(p: Pan):
        if not p.ok(): return _o(INSUFFICIENT, path_desc, ["PAN-OS XML config not parseable"])
        return fn(p)
    return wrap

def _p_val(path, ok, exp, default=None):
    def fn(p):
        v = p.text(path, default)
        if v is None: return _o(MISSING, exp, [f"{path} not set"])
        return _o(MATCH if ok(v) else MISMATCH, exp, [f"{path} = {v}"])
    return _p(exp, fn)

def _p_rules_need(kind, exp, internet=False):
    def fn(p):
        rules = p.allow_rules(internet)
        if not rules: return _o(NA, exp, ["no enabled allow rules" + (" to untrusted zones" if internet else "")])
        bad = [r.get("name") for r in rules if not p.rule_profiles(r, kind)]
        scope = (f"allow rules to {', '.join(sorted(p.untrusted()))}/any" if internet and p.untrusted() else "all allow rules")
        return _o(MISMATCH if bad else MATCH, exp, [f"{len(rules) - len(bad)}/{len(rules)} {scope} carry a {kind} profile"] + ([f"missing on: {', '.join(bad[:30])}"] if bad else []))
    return _p(exp, fn)

def _p_profiles(kind, pred, exp, *, scope="all", lic=None, predef_ok=()):
    """scope=all: every configured profile of that kind; scope=used: profiles referenced by allow rules."""
    def fn(p):
        if lic and p.licensed(*lic) is False: return _o(NA, exp, [f"not licensed ({'/'.join(lic)})"])
        prof = p.profiles(kind)
        names = set(prof) if scope == "all" else {n for r in p.allow_rules() for n in p.rule_profiles(r, kind)}
        if not names: return _o(MISSING, exp, [f"no {kind} profiles" + (" in use" if scope == "used" else " configured")])
        good = [n for n in names if (n in prof and pred(prof[n])) or n in predef_ok]
        unknown = [n for n in names if n not in prof and n not in predef_ok]
        lines = [f"{kind} profiles ({scope}): {', '.join(sorted(names))}", f"compliant: {', '.join(sorted(good)) or 'none'}"]
        if unknown: lines.append(f"predefined (not in config, not counted as compliant): {', '.join(sorted(unknown))}")
        return _o(MATCH if len(good) == len(names) else MISMATCH, exp, lines)
    return _p(exp, fn)

def _yes(e, path): return (e.findtext(path) or "").strip() == "yes"

def pan_mgmt_profiles_permitted(p):
    prof = p.entries("interface-management-profile")
    if not prof: return _o(NA, "permitted IPs on management profiles with SSH/HTTPS/SNMP", ["no interface management profiles"])
    svc = [e for e in prof if any(_yes(e, s) for s in ("https", "ssh", "snmp", "http", "telnet"))]
    if not svc: return _o(NA, "permitted IPs on management profiles with SSH/HTTPS/SNMP", [f"{len(prof)} profile(s), none enable management services"])
    bad = [e.get("name") for e in svc if not e.findall("permitted-ip/entry")]
    return _o(MISMATCH if bad else MATCH, "every management profile enabling SSH/HTTPS/SNMP has permitted IPs", [f"{len(svc)} profile(s) with management services"] + ([f"no permitted IPs: {', '.join(bad)}"] if bad else []))

def pan_mgmt_profiles_cleartext(p):
    prof = p.entries("interface-management-profile")
    if not prof: return _o(NA, "HTTP/Telnet disabled on management profiles", ["no interface management profiles"])
    bad = [e.get("name") for e in prof if _yes(e, "http") or _yes(e, "telnet")]
    return _o(MISMATCH if bad else MATCH, "no management profile enables HTTP or Telnet", [f"{len(prof)} profile(s)"] + ([f"HTTP/Telnet on: {', '.join(bad)}"] if bad else []))

def pan_permitted(p):
    e = p.all("deviceconfig/system/permitted-ip/entry")
    return _o(MATCH if e else MISSING, "management permitted IPs set", [f"{len(e)} permitted IP entr(ies)"])

def _pan_cert(p, profile=None, cert=None):
    """Certificate facts from the config (subject, issuer, expiry); returns (lines, definite_problem or None)."""
    import time
    if profile and not cert:
        pe = next((e for e in p.entries("ssl-tls-service-profile") if e.get("name") == profile), None)
        cert = (pe.findtext("certificate") or "").strip() if pe is not None else ""
    ce = next((e for e in p.entries("certificate") if e.get("name") == cert), None) if cert else None
    if ce is None: return [f"certificate {cert or '(none)'} not found in config"], None
    subj, iss = (ce.findtext("subject") or "").strip(), (ce.findtext("issuer") or "").strip()
    exp, epoch = (ce.findtext("not-valid-after") or "").strip(), (ce.findtext("expiry-epoch") or "").strip()
    lines = [f"certificate {cert}: subject {subj or '?'}", f"issuer {iss or '?'}", f"not valid after {exp or '?'}"]
    if epoch.isdigit() and int(epoch) < time.time(): return lines, "certificate expired"
    if subj and iss and subj == iss: return lines, "self-signed (issuer = subject)"
    return lines, None

def pan_webui_cert(p):
    prof = p.text("deviceconfig/system/ssl-tls-service-profile")
    if not prof: return _o(MISMATCH, "web UI uses an SSL/TLS service profile with a CA-signed certificate", ["no ssl-tls-service-profile on the management interface (default self-signed certificate)"])
    lines, bad = _pan_cert(p, profile=prof)
    if bad: return _o(MISMATCH, "web UI certificate valid and CA-signed", [f"ssl-tls-service-profile {prof}: {bad}"] + lines)
    return _o(EVIDENCE, "web UI certificate is valid and trusted", [f"ssl-tls-service-profile {prof}"] + lines + ["reviewer confirms clients trust the issuing CA"])

def pan_gp_cert(p):
    portals = p.entries("global-protect/global-protect-portal") + p.entries("global-protect-portal")
    if not portals: return _o(NA, "GlobalProtect portal certificate valid", ["no GlobalProtect portal configured"])
    lines, bads = [], []
    for pt in portals:
        prof = (pt.findtext(".//ssl-tls-service-profile") or "").strip()
        ls, bad = _pan_cert(p, profile=prof) if prof else ([f"portal {pt.get('name')}: no SSL/TLS service profile"], "no certificate profile")
        lines += [f"portal {pt.get('name')}"] + ls
        if bad: bads.append(f"{pt.get('name')}: {bad}")
    if bads: return _o(MISMATCH, "GlobalProtect portal certificate valid and CA-signed", bads + lines)
    return _o(EVIDENCE, "GlobalProtect portal certificate valid", lines + ["reviewer confirms clients trust the issuing CA"])

def pan_pq(p):
    gws = [g for g in p.entries("ike/gateway") if (g.findtext("protocol/version") or "ikev1") in ("ikev2", "ikev2-preferred")]
    if not gws: return _o(NA, "post-quantum on IKEv2 gateways", ["no IKEv2 gateways"])
    m = re.match(r"(\d+)\.(\d+)", p.version or "")
    if m and (int(m.group(1)), int(m.group(2))) < (11, 1): return _o(NA, "post-quantum on IKEv2 gateways", [f"PAN-OS {p.version} has no PQ support (11.1+)"])
    # PAN-OS has no protocol/ikev2/pq node: RFC 8784 PPK is protocol/ikev2/pq-ppk/enabled (11.1+, also seen at the
    # gateway entry level on 12.1) and RFC 9370 ML-KEM is protocol/ikev2/pq-kem/enable (11.2+). Either one counts.
    def kinds(g):
        k = []
        if _yes(g, "protocol/ikev2/pq-ppk/enabled") or _yes(g, "pq-ppk/enabled"): k.append("PPK (RFC 8784)")
        if _yes(g, "protocol/ikev2/pq-kem/enable"): k.append("ML-KEM (RFC 9370)")
        return k
    bad = [g.get("name") for g in gws if not kinds(g)]
    on = [f"{g.get('name')}: {' + '.join(kinds(g))}" for g in gws if kinds(g)]
    return _o(MISMATCH if bad else MATCH, "every IKEv2 gateway enables PQ", [f"{len(gws)} IKEv2 gateway(s)"] + on[:20] + ([f"PQ off: {', '.join(bad[:20])}"] if bad else []))

def pan_wf_region(p):
    v = p.text("deviceconfig/setting/wildfire/public-cloud-server", "wildfire.paloaltonetworks.com (default, US)")
    return _o(EVIDENCE, "WildFire region appropriate for data residency", [f"public-cloud-server {v}"])

DECODERS_AV = ("ftp", "http", "http2", "smb", "smtp")
def _av_reset_both(e, field):
    dec = {d.get("name"): d for d in e.findall("decoder/entry")}
    return all((dec.get(n) is not None and (dec[n].findtext(field) or "") == "reset-both") for n in DECODERS_AV)

def pan_default_logging(p):
    found = {}
    for name in ("intrazone-default", "interzone-default"):
        es = [e for d in p.all("default-security-rules/rules") for e in d.findall("entry") if e.get("name") == name]
        found[name] = any(_yes(e, "log-end") for e in es)
    bad = [k for k, v in found.items() if not v]
    return _o(MISMATCH if bad else MATCH, "intrazone-default and interzone-default log at session end", [f"{k}: log-end {'yes' if v else 'no (default)'}" for k, v in found.items()])

def pan_ssl_inbound(p):
    rules = [e for rb in ("rulebase", "pre-rulebase", "post-rulebase") for e in p.entries(f"{rb}/decryption/rules")]
    inb = [r.get("name") for r in rules if r.find("type/ssl-inbound-inspection") is not None]
    return _o(EVIDENCE, "inbound inspection for every published TLS server", [f"{len(inb)} inbound-inspection rule(s) of {len(rules)} decryption rule(s); reviewer compares with the published-server list"])

def pan_decrypt_cert(p):
    fwd = sorted({x.text for x in p.all("ssl-decrypt/forward-trust-certificate/rsa") + p.all("ssl-decrypt/forward-trust-certificate/ecdsa") if x.text})
    if not fwd: return _o(EVIDENCE, "decryption certificate trusted by clients", ["no forward-trust certificate configured"])
    lines = []
    for c in fwd: lines += _pan_cert(p, cert=c)[0]
    return _o(EVIDENCE, "decryption certificate trusted by clients", lines + ["reviewer confirms the CA is deployed to clients (GPO/MDM)"])

def pan_snmp_traps(p):
    v3 = p.all("log-settings/snmptrap/entry/version/v3")
    return _o(MATCH if v3 else MISSING, "SNMPv3 trap server profile configured", [f"{len(v3)} SNMPv3 trap profile(s)"])

def pan_pw_profiles(p):
    e = p.entries("mgt-config/password-profile")
    return _o(MISMATCH if e else MATCH, "no password profiles", [f"{len(e)} password profile(s)"])

def pan_authprofile_lockout(p):
    prof = p.entries("authentication-profile")
    if not prof: return _o(NA, "authentication profile lockout", ["no authentication profiles"])
    bad = []
    for e in prof:
        fa = (e.findtext("lockout/failed-attempts") or "").strip(); lt = (e.findtext("lockout/lockout-time") or "").strip()
        if not fa.isdigit() or not (1 <= int(fa) <= 5) or not lt.isdigit() or (int(lt) != 0 and int(lt) < 15): bad.append(f"{e.get('name')} (failed-attempts {fa or '-'}, lockout-time {lt or '-'})")
    return _o(MISMATCH if bad else MATCH, "failed-attempts 1-5 and lockout-time >= 15 min (or 0 = until admin unlock)", [f"{len(prof)} profile(s)"] + bad)

def _uid_zones(p): return [n for n, z in p.zones().items() if _yes(z, "enable-user-identification")]
def pan_uid_mapped(p):
    z = _uid_zones(p)
    return _o(MATCH if z else MISSING, "User-ID enabled on trusted zones", [f"User-ID zones: {', '.join(z) or 'none'}"])
def pan_uid_untrust(p):
    z = _uid_zones(p)
    if not z: return _o(NA, "User-ID only on internal zones", ["User-ID not enabled"])
    bad = [n for n in z if UNTRUST.search(n)]
    return _o(MISMATCH if bad else MATCH, "User-ID not enabled on untrusted zones", [f"User-ID zones: {', '.join(z)}"] + ([f"untrusted-looking: {', '.join(bad)}"] if bad else []))
def pan_uid_include(p):
    z = _uid_zones(p)
    if not z: return _o(NA, "Include/Exclude networks with User-ID", ["User-ID not enabled"])
    bad = [n for n in z if not p.zones()[n].findall("user-acl/include-list/member")]
    return _o(MISMATCH if bad else MATCH, "User-ID zones use an include list", ([f"no include list: {', '.join(bad)}"] if bad else [f"{len(z)} zone(s) with include lists"]))
def pan_wmi(p):
    v = p.text("user-id-collector/setting/enable-probing", "no")
    return _o(MATCH if v != "yes" else MISMATCH, "WMI probing disabled", [f"enable-probing {v}"])

def _ha(p): return _yes(p.first("deviceconfig/high-availability") or ET.Element("x"), "enabled")
def pan_ha(p): return _o(MATCH if _ha(p) else MISMATCH, "HA peer configured", ["HA enabled" if _ha(p) else "HA not enabled"])
def pan_ha_mon(p):
    if not _ha(p): return _o(NA, "HA link/path monitoring", ["HA not enabled (see 3.1)"])
    ok = p.text("deviceconfig/high-availability/group/monitoring/link-monitoring/enabled", "yes") == "yes" and bool(p.all("deviceconfig/high-availability/group/monitoring/link-monitoring/link-group/entry")) or \
         bool(p.all("deviceconfig/high-availability/group/monitoring/path-monitoring/path-group"))
    return _o(MATCH if ok else MISMATCH, "HA link or path monitoring groups configured", ["link/path group present" if ok else "no link or path monitoring group"])
def pan_ha_passive(p):
    if not _ha(p): return _o(NA, "HA passive link state / preemption", ["HA not enabled (see 3.1)"])
    return _o(EVIDENCE, "HA passive link state / preemption appropriate", [f"passive-link-state {p.text('deviceconfig/high-availability/group/mode/active-passive/passive-link-state', 'shutdown')}, preemptive {p.text('deviceconfig/high-availability/group/election-option/preemptive', 'no')}"])

def _sched(kind, ok_rx, exp):
    def fn(p):
        e = p.first(f"deviceconfig/system/update-schedule/{kind}/recurring")
        if e is None or not len(e): return _o(MISSING, exp, [f"no {kind} update schedule"])
        child = e[0]; act = (child.findtext("action") or "").strip()
        return _o(MATCH if re.fullmatch(ok_rx, child.tag) and act in ("download-and-install", "") else MISMATCH, exp, [f"{kind}: {child.tag}, action {act or '(none)'}"])
    return _p(exp, fn)

def pan_wf_session(p):
    ex = [c.tag for c in (p.first("deviceconfig/setting/wildfire/session-info-select") or []) if (c.text or "").strip() == "yes"]
    return _o(MISMATCH if ex else MATCH, "WildFire session information not excluded", ([f"excluded: {', '.join(ex)}"] if ex else ["no session fields excluded"]))

def _sev_block(e, sevs, acts):
    have = set()
    for r in e.findall("rules/entry"):
        a = r.find("action"); act = a[0].tag if a is not None and len(a) else "default"
        if act in acts:
            ss = {m.text for m in r.findall("severity/member")}
            have |= ss if "any" not in ss else set(sevs)
    return set(sevs) <= have
BLOCK_ACTS = {"reset-both", "reset-server", "reset-client", "drop", "block-ip"}

def pan_sinkhole(p):
    used = {n for r in p.allow_rules() for n in p.rule_profiles(r, "spyware")}
    prof = p.profiles("spyware")
    if not used: return _o(MISSING, "DNS sinkhole on anti-spyware profiles in use", ["no anti-spyware profile in use"])
    good = [n for n in used if n in prof and (prof[n].findall(".//lists/entry/action/sinkhole") or prof[n].findall(".//dns-security-categories/entry[action='sinkhole']"))]
    return _o(MATCH if len(good) == len(used) else MISMATCH, "every anti-spyware profile in use sinkholes malicious DNS", [f"in use: {', '.join(sorted(used))}", f"sinkhole: {', '.join(sorted(good)) or 'none'}"])

def pan_url_db(p):
    lic = p.licensed("URL Filtering", "PAN-DB")
    if lic is None: return _o(INSUFFICIENT, "PAN-DB URL filtering licensed and used", ["license list not collected"])
    return _o(MATCH if lic else MISMATCH, "PAN-DB / Advanced URL Filtering licensed", ["licensed" if lic else "no URL filtering license"])

def pan_service_any(p):
    rules = p.allow_rules()
    bad = [r.get("name") for r in rules if "any" in {m.text for m in r.findall("service/member")}]
    return _o(MISMATCH if bad else MATCH, "no allow rule uses service any", [f"{len(rules)} allow rules"] + ([f"service any: {', '.join(bad[:30])}"] if bad else []))

EDL_PREDEF = re.compile(r"panw-(highrisk|known|bulletproof|torexit)-ip-list", re.I)
def pan_ti_deny(p):
    edls = {e.get("name") for e in p.entries("external-list")}
    hit = []
    for r in p.sec_rules():
        if (r.findtext("action") or "allow") in ("deny", "drop", "reset-both", "reset-client", "reset-server") and (r.findtext("disabled") or "no") != "yes":
            mem = {m.text for m in r.findall("source/member") + r.findall("destination/member")}
            if any(EDL_PREDEF.search(m or "") or m in edls for m in mem): hit.append(r.get("name"))
    return _o(MATCH if hit else MISSING, "a deny rule uses threat-intelligence IP lists", [f"deny rules with EDLs: {', '.join(hit[:10]) or 'none'}"])

def pan_fwd_proxy(p):
    rules = [e for rb in ("rulebase", "pre-rulebase", "post-rulebase") for e in p.entries(f"{rb}/decryption/rules")]
    fp = [r.get("name") for r in rules if r.find("type/ssl-forward-proxy") is not None and (r.findtext("action") or "") == "decrypt" and (r.findtext("disabled") or "no") != "yes"]
    return _o(MATCH if fp else MISSING, "SSL forward-proxy decryption rule configured", [f"{len(fp)} forward-proxy decrypt rule(s)"])

def _zpp_untrusted(pred, exp):
    def fn(p):
        zones = p.zones(); un = p.untrusted() or set(zones)
        if not zones: return _o(INSUFFICIENT, exp, ["no zones in the collected config"])
        zpp = {e.get("name"): e for e in p.entries("zone-protection-profile")}
        bad = []
        for n in sorted(un):
            pn = zones[n].findtext("network/zone-protection-profile") if n in zones else None
            if not pn or pn not in zpp or not pred(zpp[pn]): bad.append(f"{n} ({pn or 'no profile'})")
        scope = "untrusted zones" if p.untrusted() else "all zones (no zone name looks untrusted)"
        return _o(MISMATCH if bad else MATCH, exp, [f"{len(un)} {scope}"] + ([f"not compliant: {', '.join(bad[:20])}"] if bad else []))
    return _p(exp, fn)
def _zpp_syn(e): return _yes(e, "flood/tcp-syn/enable") and e.find("flood/tcp-syn/syn-cookies") is not None
def _zpp_flood(e): return all(_yes(e, f"flood/{t}/enable") for t in ("tcp-syn", "udp", "icmp", "icmpv6", "other-ip"))
def _zpp_recon(e):
    sc = {s.get("name"): s for s in e.findall("scan/entry")}
    return all(n in sc and sc[n].find("action") is not None and len(sc[n].find("action")) and sc[n].find("action")[0].tag in ("block", "block-ip") for n in ("8001", "8002", "8003"))
def _zpp_crafted(e): return all(_yes(e, t) for t in ("discard-ip-spoof", "discard-strict-source-routing", "discard-loose-source-routing"))

def pan_df_alert(p):
    prof = p.profiles("data-filtering")
    hits = [n for n, e in prof.items() if any((r.findtext("alert-threshold") or "0").isdigit() and int(r.findtext("alert-threshold") or "0") > 0 for r in e.findall("rules/entry"))]
    return _o(MATCH if hits else MISSING, "a data-filtering profile alerts on card/SSN thresholds", [f"profiles with alert thresholds: {', '.join(hits) or 'none'}"])

PAN_CIS_120 = {c.ctrl_id: c for c in [
    Check("1.1.1.2", "config", _p("SNMPv3 traps", pan_snmp_traps)),
    Check("1.1.3", "config", _p_val("deviceconfig/setting/management/enable-log-high-dp-load", lambda v: v == "yes", "enable-log-high-dp-load yes", "no")),
    Check("1.2.1", "config", _p("permitted IPs", pan_permitted)),
    Check("1.2.2", "config", _p("management profiles permitted IPs", pan_mgmt_profiles_permitted)),
    Check("1.2.4", "config", _p("management profiles HTTP/Telnet", pan_mgmt_profiles_cleartext)),
    Check("1.2.5", "semi", _p("web UI certificate", pan_webui_cert), evidence="Certificate chain and expiry of the management certificate"),
    Check("1.3.7", "config", _p_val("mgt-config/password-complexity/password-change/expiration-period", lambda v: v.isdigit() and 0 < int(v) <= 90, "password expiration-period 1-90 days")),
    Check("1.3.8", "config", _p_val("mgt-config/password-complexity/new-password-differs-by-characters", lambda v: v.isdigit() and int(v) >= 3, "new-password-differs-by-characters >= 3")),
    Check("1.3.10", "config", _p("password profiles", pan_pw_profiles)),
    Check("1.4.2", "config", _p("auth profile lockout", pan_authprofile_lockout)),
    Check("1.6.1", "config", _p_val("deviceconfig/system/server-verification", lambda v: v == "yes", "server-verification yes", "no")),
    Check("1.6.3", "semi", _p("GlobalProtect certificate", pan_gp_cert), evidence="Portal/gateway certificate chain and expiry"),
    Check("1.7.1", "config", _p("IKEv2 PQ", pan_pq)),
    Check("2.1", "config", _p("User-ID", pan_uid_mapped)),
    Check("2.2", "config", _p("WMI probing", pan_wmi)),
    Check("2.3", "config", _p("User-ID zones", pan_uid_untrust)),
    Check("2.4", "config", _p("User-ID include", pan_uid_include)),
    Check("2.5", "human", evidence="AD group membership / permissions of the User-ID service account (screenshot or export)"),
    Check("2.6", "human", evidence="GPO showing the User-ID account is denied interactive logon"),
    Check("2.7", "human", evidence="GPO / AD settings showing remote access is denied for the User-ID account"),
    Check("3.1", "config", _p("HA", pan_ha)),
    Check("3.2", "config", _p("HA monitoring", pan_ha_mon)),
    Check("3.3", "semi", _p("HA passive/preempt", pan_ha_passive)),
    Check("4.1", "config", _sched("anti-virus", r"hourly|every-\d+-mins?", "anti-virus updates hourly (or shorter), download-and-install")),
    Check("4.2", "config", _sched("threats", r"daily|hourly|every-\d+-mins?", "threat updates daily or shorter, download-and-install")),
    Check("5.2", "config", _p_rules_need("wildfire-analysis", "WildFire analysis profile on every allow rule")),
    Check("5.3", "config", _p_val("deviceconfig/setting/ssl-decrypt/allow-forward-decrypted-content", lambda v: v == "yes", "allow-forward-decrypted-content yes", "no")),
    Check("5.4", "config", _p("WildFire session info", pan_wf_session)),
    Check("5.6", "config", _sched("wildfire", r"real-time", "WildFire updates real-time")),
    Check("5.7", "semi", _p("WildFire region", pan_wf_region), evidence="Data-residency decision for the WildFire cloud region"),
    Check("5.8", "config", collectors=("PAN-EV-LICENSE",), fn=_p_profiles("wildfire-analysis", lambda e: bool(e.findall(".//inline-cloud-analysis")) and "yes" in [x.text for x in e.iter() if x.tag in ("inline-cloud-analysis", "enable")], "inline cloud analysis on WildFire profiles", lic=("Advanced WildFire",))),
    Check("6.1", "config", _p_profiles("virus", lambda e: _av_reset_both(e, "action") and _av_reset_both(e, "wildfire-action"), "AV profiles reset-both on ftp/http/http2/smb/smtp (signature + WildFire)", predef_ok=("strict",))),
    Check("6.2", "config", _p_rules_need("virus", "antivirus profile on every allow rule")),
    Check("6.3", "config", _p_profiles("spyware", lambda e: _sev_block(e, ("critical", "high", "medium"), BLOCK_ACTS), "anti-spyware profiles block critical/high/medium", scope="used", predef_ok=("strict",))),
    Check("6.4", "config", _p("DNS sinkhole", pan_sinkhole)),
    Check("6.5", "config", _p_rules_need("spyware", "anti-spyware profile on allow rules to untrusted zones", internet=True)),
    Check("6.6", "config", _p_profiles("vulnerability", lambda e: _sev_block(e, ("critical", "high"), BLOCK_ACTS), "vulnerability profiles block critical/high", scope="used", predef_ok=("strict",))),
    Check("6.7", "config", _p_rules_need("vulnerability", "vulnerability profile on every allow rule")),
    Check("6.8", "config", collectors=("PAN-EV-LICENSE",), fn=_p("PAN-DB", pan_url_db)),
    Check("6.9", "config", _p_profiles("url-filtering", lambda e: bool(e.findall("block/member") or e.findall("override/member")), "URL profiles block or override categories")),
    Check("6.10", "config", _p_profiles("url-filtering", lambda e: not e.findall("allow/member") and (e.findtext("log-container-page-only") or "yes") == "no", "URL profiles log every URL (no allow list, log-container-page-only no)")),
    Check("6.11", "config", _p_profiles("url-filtering", lambda e: all(_yes(e, t) for t in ("log-http-hdr-xff", "log-http-hdr-user-agent", "log-http-hdr-referer")), "URL profiles log XFF, User-Agent and Referer")),
    Check("6.12", "config", _p_rules_need("url-filtering", "URL filtering profile on allow rules to untrusted zones", internet=True)),
    Check("6.13", "config", _p("data filtering alerts", pan_df_alert)),
    Check("6.14", "config", _p_rules_need("data-filtering", "data-filtering profile on allow rules to untrusted zones", internet=True)),
    Check("6.15", "config", _zpp_untrusted(_zpp_syn, "untrusted zones: zone protection with SYN cookies")),
    Check("6.16", "config", _zpp_untrusted(_zpp_flood, "untrusted zones: flood protection for SYN/UDP/ICMP/ICMPv6/other-IP")),
    Check("6.17", "config", _zpp_untrusted(_zpp_recon, "untrusted zones: reconnaissance protection (8001-8003) block")),
    Check("6.18", "config", _zpp_untrusted(_zpp_crafted, "untrusted zones: drop spoofed and source-routed packets")),
    Check("6.19", "config", _p_profiles("url-filtering", lambda e: (e.findtext("credential-enforcement/mode/disabled") is None and e.find("credential-enforcement/mode") is not None and len(e.find("credential-enforcement/mode")) > 0 and e.find("credential-enforcement/mode")[0].tag != "disabled") and bool(e.findall("credential-enforcement/block/member") or e.findall("credential-enforcement/continue/member")), "URL profiles block/continue credential submission")),
    Check("6.20", "config", _p_profiles("virus", lambda e: _av_reset_both(e, "mlav-action"), "AV profiles: inline ML action reset-both on ftp/http/http2/smb/smtp", predef_ok=("strict",))),
    Check("6.21", "config", _p_profiles("virus", lambda e: bool(e.findall("mlav-engine-filebased-enabled/entry")) and all((x.findtext("mlav-policy-action") or "") == "enable" for x in e.findall("mlav-engine-filebased-enabled/entry")), "AV profiles: inline ML enabled for all file types")),
    Check("6.22", "config", collectors=("PAN-EV-LICENSE",), fn=_p_profiles("vulnerability", lambda e: _yes(e, "cloud-inline-analysis"), "vulnerability profiles: inline cloud analysis", scope="used", lic=("Adv Threat Prevention", "Advanced Threat Prevention"))),
    Check("6.23", "config", collectors=("PAN-EV-LICENSE",), fn=_p_profiles("url-filtering", lambda e: _yes(e, "cloud-inline-cat"), "URL profiles: cloud inline categorization", scope="used", lic=("Advanced URL Filtering",))),
    Check("6.24", "config", collectors=("PAN-EV-LICENSE",), fn=_p_profiles("spyware", lambda e: _yes(e, "cloud-inline-analysis"), "anti-spyware profiles: inline cloud analysis", scope="used", lic=("Adv Threat Prevention", "Advanced Threat Prevention"))),
    Check("6.25", "config", collectors=("PAN-EV-LICENSE",), fn=_p_profiles("spyware", lambda e: bool(e.findall(".//dns-security-categories/entry")), "anti-spyware profiles: DNS policies configured", scope="used", lic=("DNS Security",))),
    Check("7.2", "config", _p("service any", pan_service_any)),
    Check("7.3", "config", _p("threat-intel deny", pan_ti_deny)),
    Check("7.4", "config", _p("default rule logging", pan_default_logging)),
    Check("8.1", "config", _p("forward proxy", pan_fwd_proxy)),
    Check("8.2", "semi", _p("inbound inspection", pan_ssl_inbound), evidence="Published TLS server list vs inbound-inspection rules"),
    Check("8.3", "semi", _p("decryption certificate", pan_decrypt_cert), evidence="Forward-trust CA deployed to clients (GPO/MDM evidence)"),
]}

# framework key, version -> (vendor, checks). Bound to the exact imported benchmark; a different version is not scored.
REGISTRY = {
    ("cis:fortigate:1-0-1", "1.0.1"): ("fortinet", FGT_CIS_101),
    ("cis:pan-os:1-2-0", "1.2.0"): ("paloalto", PAN_CIS_120),
}

def facts(vendor, cfg):
    return Forti(cfg) if vendor == "fortinet" else Pan(cfg) if vendor == "paloalto" else None

def evaluate(vendor, cfg, assigned, os_version=None):
    """assigned: [{id, key, version, kind}] → [(framework_id, Check, Outcome)] for registry benchmarks on this asset.
    os_version: the asset's polled OS version, used when the config itself carries none."""
    out, fx = [], None
    for f in assigned:
        reg = REGISTRY.get((f.get("key"), str(f.get("version") or "")))
        if not reg or reg[0] != vendor: continue
        if fx is None:
            fx = facts(vendor, cfg)
            if not fx.version and os_version:
                m = re.search(r"(\d+\.\d+(?:\.\d+)*)", os_version); fx.version = m.group(1) if m else ""
        for chk in reg[1].values():
            if chk.fn is None:
                out.append((f["id"], chk, _o(EVIDENCE, chk.evidence or "human attestation", ["no device data can answer this; attach evidence and attest"])))
                continue
            try:
                res = chk.fn(fx)
            except Exception as e:   # a check bug must never score a control
                res = _o(INSUFFICIENT, "check error", [f"{type(e).__name__}: {e}"[:200]])
            if chk.mode == "semi" and res.result == MATCH: res = Outcome(EVIDENCE, res.expected, res.lines)
            out.append((f["id"], chk, res))
    return out

STATUS = {MATCH: "NotAFinding", MISMATCH: "Open", MISSING: "Open", NA: "Not_Applicable"}

def status_for(chk: Check, res: Outcome):
    """Checklist status a result sets, or None (evidence only / insufficient)."""
    if res.result in (INSUFFICIENT, EVIDENCE): return None
    if chk.mode == "human": return None
    if chk.mode == "semi" and res.result == MATCH: return None
    return STATUS.get(res.result)

def inventory():
    rows = []
    for (key, ver), (vendor, checks) in REGISTRY.items():
        for c in checks.values():
            rows.append({"framework_key": key, "version": ver, "vendor": vendor, "ctrl_id": c.ctrl_id, "mode": c.mode, "expiry_days": c.expiry_days, "collectors": list(c.collectors)})
    return rows
