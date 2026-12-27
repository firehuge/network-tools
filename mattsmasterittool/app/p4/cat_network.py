"""B-81 Phase 2: Network fulfillment handlers for the service catalog.

Registers approval-gated handlers (via catfulfill.register_catalog_handler) for:
  * Firewall Rule Request  (fw_rule):     PAN-OS (standalone + Panorama), FortiGate (standalone + FortiManager),
                                          pfSense, Junos SRX
  * Switch Port Change     (switch_port): Cisco IOS-XE, Cisco Meraki, Juniper Mist
  * Load Balancer VIP      (lb_vip):      F5 BIG-IP

Safety:
  * Handlers only run from catfulfill.execute_fulfillment(), which refuses anything whose change is not Approved.
  * Controller guardrail: a controller-managed firewall is NEVER contacted directly. PAN-OS goes to Panorama
    (device group), FortiGate goes to FortiManager (ADOM / policy package). Missing / disconnected controller,
    missing controller credentials, or an unsupported controller => Manual fallback, never a direct push.
  * Connections reuse the device's saved Config-backup connection (cfg_targets) and its saved credential
    (vault credential or same-method device credential) via netcfg; cloud switches reuse the org's Meraki / Mist
    connection. Hosts come from the CMDB asset (anti-SSRF), TLS verification follows the saved connection.
  * Every vendor call goes through an injectable transport (HTTP_TRANSPORT / SSH_RUNNER / MERAKI_TRANSPORT /
    MIST_TRANSPORT) so tests never touch real devices. Secrets are never logged, previewed or returned.
"""
from __future__ import annotations

import ipaddress
import json
import re
import xml.sax.saxutils as _xs
from typing import Any, Callable, Optional
from urllib.parse import quote

import httpx
from fastapi import APIRouter

from ..db import q
from . import catfulfill as cf

router = APIRouter()
SCHEMA = ""

HTTP_TIMEOUT = 30.0

# Injectable transports (tests). None = real network.
HTTP_TRANSPORT: Optional[httpx.BaseTransport] = None
MERAKI_TRANSPORT: Optional[httpx.BaseTransport] = None
MIST_TRANSPORT: Optional[httpx.BaseTransport] = None
SSH_RUNNER: Optional[Callable[..., str]] = None   # (host, port, username, password, commands:list[str]) -> str


def migrate():
    pass


def tick():
    pass


# ====================================================================== validation helpers
class Invalid(ValueError):
    pass


_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$")
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._/-]{0,30}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DESC_RE = re.compile(r"^[A-Za-z0-9 ._,:/()#@+-]{0,120}$")
_APP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_CISCO_IF_RE = re.compile(
    r"^(?:(?:Gi|GigabitEthernet|Fa|FastEthernet|Te|TenGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet|"
    r"Hu|HundredGigE|Eth|Ethernet|Fi|FiveGigabitEthernet|Tw|TwoGigabitEthernet|mgmt|Management))"
    r"\d{1,2}(?:/\d{1,2}){0,3}$", re.I)
_MIST_PORT_RE = re.compile(r"^(?:ge|xe|et|mge)-\d{1,2}/\d{1,2}/\d{1,3}$")
_PFS_IF_RE = re.compile(r"^(?:wan|lan|opt\d{1,2}|[a-z][a-z0-9_]{0,30})$")
_PORT_SPEC_RE = re.compile(r"^(tcp|udp)[/: ](\d{1,5})(?:-(\d{1,5}))?$", re.I)


def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "1" if v else ""
    return str(v).strip()


def _truthy(v: Any) -> bool:
    return _s(v).lower() in ("1", "true", "yes", "on", "enable", "enabled", "checked")


def safe_name(v: Any, label: str, rx: re.Pattern = _NAME_RE, required: bool = True) -> str:
    s = _s(v)
    if not s:
        if required:
            raise Invalid(f"{label} is required")
        return ""
    if _CTRL_RE.search(s) or not rx.match(s):
        raise Invalid(f"{label} may only contain letters, digits, dot, dash and underscore (max 63 characters)")
    return s


def safe_text(v: Any, label: str, required: bool = False, maxlen: int = 120) -> str:
    s = _s(v)
    if not s:
        if required:
            raise Invalid(f"{label} is required")
        return ""
    if len(s) > maxlen or not _DESC_RE.match(s):
        raise Invalid(f"{label} contains characters that are not allowed (letters, digits, spaces and . _ , : / ( ) # @ + - only)")
    return s


def _ip_token(tok: str, label: str) -> str:
    tok = tok.strip()
    if "-" in tok and "/" not in tok:   # range a-b
        a, b = [x.strip() for x in tok.split("-", 1)]
        try:
            ia, ib = ipaddress.ip_address(a), ipaddress.ip_address(b)
        except ValueError:
            raise Invalid(f"{label}: '{tok}' is not a valid IP range")
        if ia.version != ib.version or int(ia) > int(ib):
            raise Invalid(f"{label}: '{tok}' is not a valid IP range")
        return f"{ia}-{ib}"
    try:
        if "/" in tok:
            return str(ipaddress.ip_network(tok, strict=False))
        return str(ipaddress.ip_address(tok))
    except ValueError:
        raise Invalid(f"{label}: '{tok}' is not a valid IP address or CIDR")


def parse_addrs(v: Any, label: str, required: bool = True) -> list[str]:
    """'any' or a comma/space separated list of IPs, CIDRs or ranges. -> ['any'] or normalized list."""
    if isinstance(v, (list, tuple)):
        v = ",".join(_s(x) for x in v)
    s = _s(v)
    if not s:
        if required:
            raise Invalid(f"{label} is required (use 'any' for all addresses)")
        return []
    if _CTRL_RE.search(s):
        raise Invalid(f"{label} contains control characters")
    if s.lower() in ("any", "all", "0.0.0.0/0", "::/0"):
        return ["any"]
    toks = [t for t in re.split(r"[,\s]+", s) if t]
    if len(toks) > 50:
        raise Invalid(f"{label}: too many addresses (max 50)")
    out = [_ip_token(t, label) for t in toks]
    if any(t.lower() == "any" for t in toks):
        raise Invalid(f"{label}: 'any' cannot be mixed with specific addresses")
    return out


def port_num(v: Any, label: str) -> int:
    s = _s(v)
    if not s.isdigit() or not (1 <= int(s) <= 65535):
        raise Invalid(f"{label} must be a port number between 1 and 65535")
    return int(s)


def parse_service(v: Any, label: str = "Service / port", default: str = "") -> dict[str, Any]:
    """Accepts 'any', 'application-default', 'tcp/443', 'tcp/8000-8010', 'udp/53'. -> dict."""
    s = _s(v) or default
    if not s or s.lower() == "any":
        return {"kind": "any", "text": "any"}
    if s.lower() in ("application-default", "app-default"):
        return {"kind": "app-default", "text": "application-default"}
    if _CTRL_RE.search(s):
        raise Invalid(f"{label} contains control characters")
    m = _PORT_SPEC_RE.match(s)
    if not m and s.isdigit():
        m = _PORT_SPEC_RE.match("tcp/" + s)
    if not m:
        raise Invalid(f"{label} must look like tcp/443, udp/53, tcp/8000-8010, application-default or any")
    proto, lo = m.group(1).lower(), int(m.group(2))
    hi = int(m.group(3)) if m.group(3) else lo
    if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
        raise Invalid(f"{label}: ports must be between 1 and 65535 and the range start must not exceed the end")
    return {"kind": "port", "proto": proto, "lo": lo, "hi": hi,
            "text": f"{proto}/{lo}" + (f"-{hi}" if hi != lo else "")}


def vlan_num(v: Any, label: str, required: bool = True) -> Optional[int]:
    s = _s(v)
    if not s:
        if required:
            raise Invalid(f"{label} is required")
        return None
    if not s.isdigit() or not (1 <= int(s) <= 4094):
        raise Invalid(f"{label} must be a VLAN number between 1 and 4094")
    return int(s)


def choice(v: Any, label: str, options: dict[str, str], default: Optional[str] = None) -> str:
    s = _s(v).lower()
    if not s and default is not None:
        return default
    if s in options:
        return options[s]
    raise Invalid(f"{label} must be one of: {', '.join(sorted(set(options.values())))}")


def _xe(s: Any) -> str:
    return _xs.escape(str(s), {'"': "&quot;", "'": "&apos;"})


# ====================================================================== request input assembly
def _inputs(ctx: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    data = dict(ctx.get("data") or {})
    vend = dict(data.get("_vendor") or {})
    return data, vend


def _fw_rules(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Rules from vendor fields (single rule) or from the catalog 'Rules' rows."""
    data, vend = _inputs(ctx)
    rows = data.get("rules")
    base: list[dict[str, Any]] = []
    if isinstance(rows, list):
        base = [r for r in rows if isinstance(r, dict)]
    common = {k: vend[k] for k in vend}
    if base:
        out = []
        for i, r in enumerate(base):
            m = dict(common)
            m.setdefault("source", r.get("src"))
            m.setdefault("destination", r.get("dst"))
            if not _s(m.get("source")):
                m["source"] = r.get("src")
            if not _s(m.get("destination")):
                m["destination"] = r.get("dst")
            if not _s(m.get("service")):
                ports = r.get("ports")
                if isinstance(ports, list):
                    ports = ",".join(_s(p) for p in ports)
                m["service"] = ports
            if not _s(m.get("action")):
                m["action"] = r.get("action")
            if not _s(m.get("justification")):
                m["justification"] = r.get("justification")
            if len(base) > 1 and _s(m.get("rule_name")):
                m["rule_name"] = f"{_s(m['rule_name'])}-{i + 1}"
            out.append(m)
        return out
    m = dict(common)
    for k_v, k_d in (("source", "src"), ("destination", "dst"), ("service", "ports"), ("action", "action")):
        if not _s(m.get(k_v)) and _s(data.get(k_d)):
            m[k_v] = data.get(k_d)
    return [m]


def _any_any_check(src: list[str], dst: list[str], action_allow: bool, m: dict[str, Any], errors: list[str], warnings: list[str]) -> None:
    if src == ["any"] and dst == ["any"] and action_allow:
        just = _s(m.get("justification"))
        if not (_truthy(m.get("allow_any_any")) and len(just) >= 10):
            errors.append("Allowing any source to any destination is overly broad: tick 'Allow any-to-any' and give a business justification (at least 10 characters), or narrow the source/destination")
        else:
            warnings.append("WARNING: this rule allows ANY source to ANY destination. Review carefully before approving.")


# ====================================================================== firewall rule normalization per vendor
ALLOW_WORDS = {"allow": "allow", "permit": "allow", "accept": "allow", "pass": "allow",
               "deny": "deny", "drop": "deny", "block": "deny", "reject": "deny"}


def _action(m: dict[str, Any]) -> str:
    a = _s(m.get("action")).lower() or "allow"
    # catalog dropdowns may say "Allow" / "Deny" / "Allow (temporary)"
    for w, norm in ALLOW_WORDS.items():
        if a.startswith(w):
            return norm
    raise Invalid(f"Action '{a[:30]}' is not recognized (use allow or deny)")


def _rule_name(m: dict[str, Any], ctx: dict[str, Any], prefix: str = "mmit") -> str:
    n = _s(m.get("rule_name")) or _s(m.get("policy_name"))
    if n:
        return safe_name(n, "Rule name")
    cid = ctx.get("change_id") or ctx.get("ticket_id") or "req"
    return f"{prefix}-rule-{cid}"


def norm_panos(ctx):
    _, vend = _inputs(ctx)
    rules, errors, warnings = [], [], []
    for m in _fw_rules(ctx):
        try:
            act = _action(m)
            r = {
                "name": _rule_name(m, ctx),
                "from": safe_name(m.get("source_zone"), "Source zone", _ZONE_RE),
                "to": safe_name(m.get("dest_zone"), "Destination zone", _ZONE_RE),
                "source": parse_addrs(m.get("source"), "Source IP / CIDR"),
                "destination": parse_addrs(m.get("destination"), "Destination IP / CIDR"),
                "application": [safe_name(a, "Application", _APP_RE) for a in (re.split(r"[,\s]+", _s(m.get("application"))) if _s(m.get("application")) else ["any"])],
                "service": parse_service(m.get("service"), default="application-default"),
                "action": act,
                "log_end": _truthy(m.get("log_end")) if "log_end" in m else True,
            }
            _any_any_check(r["source"], r["destination"], act == "allow", m, errors, warnings)
            rules.append(r)
        except Invalid as e:
            errors.append(str(e))
    dg = _s(vend.get("device_group"))
    commit = _truthy(vend.get("commit"))
    return {"rules": rules, "device_group": dg, "commit": commit}, errors, warnings


def panos_rule_xml(r: dict[str, Any]) -> str:
    def mem(tag, vals):
        return f"<{tag}>" + "".join(f"<member>{_xe(v)}</member>" for v in vals) + f"</{tag}>"
    svc = "application-default" if r["service"]["kind"] in ("app-default",) else (
        "any" if r["service"]["kind"] == "any" else "application-default")
    body = (mem("from", [r["from"]]) + mem("to", [r["to"]]) + mem("source", r["source"]) + mem("destination", r["destination"])
            + mem("source-user", ["any"]) + mem("application", r["application"]) + mem("service", [svc])
            + f"<action>{'allow' if r['action'] == 'allow' else 'deny'}</action>"
            + f"<log-end>{'yes' if r['log_end'] else 'no'}</log-end>")
    if r["service"]["kind"] == "port":
        body += f"<description>{_xe('Requested service ' + r['service']['text'] + ' (service object must match)')}</description>"
    return f'<entry name="{_xe(r["name"])}">{body}</entry>'


def panos_service_calls(r):
    if r["service"]["kind"] != "port":
        return None
    s = r["service"]
    nm = f"svc-{s['proto']}-{s['lo']}" + (f"-{s['hi']}" if s["hi"] != s["lo"] else "")
    port = f"{s['lo']}" + (f"-{s['hi']}" if s["hi"] != s["lo"] else "")
    return nm, f"<protocol><{s['proto']}><port>{port}</port></{s['proto']}></protocol>"


def norm_fortigate(ctx):
    _, vend = _inputs(ctx)
    rules, errors, warnings = [], [], []
    for m in _fw_rules(ctx):
        try:
            act = _action(m)
            r = {
                "name": _rule_name(m, ctx, "mmit"),
                "srcintf": safe_name(m.get("srcintf"), "Incoming interface", _IFACE_RE),
                "dstintf": safe_name(m.get("dstintf"), "Outgoing interface", _IFACE_RE),
                "source": parse_addrs(m.get("source"), "Source CIDR / address"),
                "destination": parse_addrs(m.get("destination"), "Destination CIDR / address"),
                "service": parse_service(m.get("service"), default="any"),
                "action": "accept" if act == "allow" else "deny",
                "nat": _truthy(m.get("nat")),
                "logtraffic": choice(m.get("logtraffic"), "Log traffic", {"all": "all", "utm": "utm", "disable": "disable"}, "all"),
                "vdom": safe_name(m.get("vdom"), "VDOM", _ZONE_RE, required=False) or "root",
            }
            if r["source"] != ["any"] and any("-" in a for a in r["source"]) or r["destination"] != ["any"] and any("-" in a for a in r["destination"]):
                raise Invalid("FortiGate address ranges are not supported here; use CIDRs")
            _any_any_check(r["source"], r["destination"], act == "allow", m, errors, warnings)
            rules.append(r)
        except Invalid as e:
            errors.append(str(e))
    return {"rules": rules, "scope": _s(vend.get("adom_package"))}, errors, warnings


def _fgt_addr_name(prefix, a):
    return f"{prefix}-" + a.replace("/", "_").replace(":", "-")


def _fgt_subnet(a):
    if "/" in a:
        n = ipaddress.ip_network(a, strict=False)
        if n.version == 6:
            return None, f"{n.network_address}/{n.prefixlen}"
        return f"{n.network_address} {n.netmask}", None
    ip = ipaddress.ip_address(a)
    return (f"{ip} 255.255.255.255", None) if ip.version == 4 else (None, f"{ip}/128")


def fgt_objects(r):
    """-> list of (path, payload) address/service objects the policy references, and policy payload."""
    objs, src_names, dst_names, svc_names = [], [], [], []
    for side, addrs, names in (("src", r["source"], src_names), ("dst", r["destination"], dst_names)):
        if addrs == ["any"]:
            names.append("all")
            continue
        for a in addrs:
            nm = _fgt_addr_name("mmit", a)
            v4, v6 = _fgt_subnet(a)
            if v4:
                objs.append(("firewall/address", {"name": nm, "subnet": v4}))
            else:
                objs.append(("firewall/address6", {"name": nm, "ip6": v6}))
            names.append(nm)
    svc = r["service"]
    if svc["kind"] == "port":
        nm = f"mmit-{svc['proto']}-{svc['lo']}" + (f"-{svc['hi']}" if svc["hi"] != svc["lo"] else "")
        rng = f"{svc['lo']}" + (f"-{svc['hi']}" if svc["hi"] != svc["lo"] else "")
        objs.append(("firewall.service/custom", {"name": nm, f"{svc['proto']}-portrange": rng}))
        svc_names.append(nm)
    else:
        svc_names.append("ALL")
    pol = {
        "name": r["name"],
        "srcintf": [{"name": r["srcintf"]}], "dstintf": [{"name": r["dstintf"]}],
        "srcaddr": [{"name": n} for n in src_names], "dstaddr": [{"name": n} for n in dst_names],
        "service": [{"name": n} for n in svc_names],
        "action": r["action"], "schedule": "always",
        "nat": "enable" if r["nat"] else "disable",
        "logtraffic": r["logtraffic"],
    }
    return objs, pol


def norm_pfsense(ctx):
    rules, errors, warnings = [], [], []
    for m in _fw_rules(ctx):
        try:
            raw_act = _s(m.get("action")).lower()
            act = "reject" if raw_act.startswith("reject") else ("pass" if _action(m) == "allow" else "block")
            iface = _s(m.get("interface")).lower()
            if not _PFS_IF_RE.match(iface):
                raise Invalid("Interface must be a pfSense interface such as wan, lan or opt1")
            proto = choice(m.get("protocol"), "Protocol", {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "any": "any"}, "")
            svc = parse_service(m.get("service") or m.get("dest_port"), "Destination port", default="any")
            if not proto:
                proto = svc["proto"] if svc["kind"] == "port" else "any"
            if proto in ("icmp", "any") and svc["kind"] == "port" and _s(m.get("protocol")):
                raise Invalid("Destination ports only apply to TCP or UDP")
            r = {
                "interface": iface, "protocol": proto,
                "source": parse_addrs(m.get("source"), "Source CIDR"),
                "destination": parse_addrs(m.get("destination"), "Destination CIDR"),
                "service": svc, "action": act,
                "description": safe_text(m.get("description"), "Description") or f"MMIT request change {ctx.get('change_id') or ''}".strip(),
                "log": _truthy(m.get("log")),
                "gateway": safe_name(m.get("gateway"), "Policy gateway", _NAME_RE, required=False),
            }
            if len(r["source"]) > 1 or len(r["destination"]) > 1 or any("-" in a for a in r["source"] + r["destination"] if a != "any"):
                raise Invalid("pfSense rules take one source and one destination (single IP or CIDR, or any)")
            _any_any_check(r["source"], r["destination"], act == "pass", m, errors, warnings)
            rules.append(r)
        except Invalid as e:
            errors.append(str(e))
    return {"rules": rules}, errors, warnings


def pfsense_payload(r):
    def ep(addrs):
        return "any" if addrs == ["any"] else addrs[0]
    p = {"type": r["action"], "interface": [r["interface"]], "ipprotocol": "inet",
         "protocol": None if r["protocol"] == "any" else r["protocol"],
         "source": ep(r["source"]), "destination": ep(r["destination"]),
         "descr": r["description"], "log": r["log"], "apply": True}
    if r["service"]["kind"] == "port" and r["protocol"] in ("tcp", "udp"):
        s = r["service"]
        p["destination_port"] = f"{s['lo']}" + (f"-{s['hi']}" if s["hi"] != s["lo"] else "")
    if r["gateway"]:
        p["gateway"] = r["gateway"]
    return p


def norm_junos(ctx):
    rules, errors, warnings = [], [], []
    for m in _fw_rules(ctx):
        try:
            act = _action(m)
            r = {
                "from": safe_name(m.get("from_zone"), "From zone", _ZONE_RE),
                "to": safe_name(m.get("to_zone"), "To zone", _ZONE_RE),
                "name": _rule_name(m, ctx),
                "source": parse_addrs(m.get("source"), "Source address / CIDR"),
                "destination": parse_addrs(m.get("destination"), "Destination address / CIDR"),
                "application": safe_name(m.get("application"), "Application", _APP_RE, required=False),
                "service": parse_service(m.get("service"), "Application / port", default="any"),
                "action": "permit" if act == "allow" else "deny",
                "log": _truthy(m.get("log_session")),
            }
            if any("-" in a for a in r["source"] + r["destination"] if a != "any"):
                raise Invalid("Junos address ranges are not supported here; use CIDRs")
            _any_any_check(r["source"], r["destination"], act == "allow", m, errors, warnings)
            rules.append(r)
        except Invalid as e:
            errors.append(str(e))
    return {"rules": rules}, errors, warnings


def junos_commands(rules):
    cmds = []
    for r in rules:
        z = f"security policies from-zone {r['from']} to-zone {r['to']} policy {r['name']}"
        books = set()
        for side, addrs in (("source", r["source"]), ("destination", r["destination"])):
            if addrs == ["any"]:
                cmds.append(f"set {z} match {side}-address any")
                continue
            for a in addrs:
                cidr = a if "/" in a else f"{a}/{'32' if ':' not in a else '128'}"
                nm = "mmit-" + a.replace("/", "_").replace(":", "-")
                if (r["from"] if side == "source" else r["to"], nm) not in books:
                    cmds.append(f"set security zones security-zone {r['from'] if side == 'source' else r['to']} address-book address {nm} {cidr}")
                cmds.append(f"set {z} match {side}-address {nm}")
        if r["application"]:
            cmds.append(f"set {z} match application {r['application']}")
        elif r["service"]["kind"] == "port":
            s = r["service"]
            nm = f"mmit-{s['proto']}-{s['lo']}" + (f"-{s['hi']}" if s["hi"] != s["lo"] else "")
            cmds.append(f"set applications application {nm} protocol {s['proto']} destination-port {s['lo']}" + (f"-{s['hi']}" if s["hi"] != s["lo"] else ""))
            cmds.append(f"set {z} match application {nm}")
        else:
            cmds.append(f"set {z} match application any")
        cmds.append(f"set {z} then {r['action']}")
        if r["log"]:
            cmds.append(f"set {z} then log session-close")
    return cmds


# ====================================================================== switch ports & LB normalization
def norm_cisco(ctx):
    data, v = _inputs(ctx)
    errors = []
    out = {}
    try:
        iface = _s(v.get("interface")) or _s(data.get("Port")) or _s(data.get("port"))
        if not _CISCO_IF_RE.match(iface) or _CTRL_RE.search(iface):
            raise Invalid("Interface must be a Cisco interface name such as GigabitEthernet1/0/12 or Gi1/0/12")
        out["interface"] = iface
        out["mode"] = choice(v.get("mode"), "Port mode", {"access": "access", "trunk": "trunk"}, "access")
        out["vlan"] = vlan_num(v.get("access_vlan") or v.get("vlan") or data.get("VLAN"), "Access VLAN", required=False)
        out["voice_vlan"] = vlan_num(v.get("voice_vlan"), "Voice VLAN", required=False)
        out["description"] = safe_text(v.get("description") or data.get("Description"), "Port description")
        out["admin"] = choice(v.get("admin_state"), "Admin state", {"up": "up", "enable": "up", "enabled": "up", "down": "down", "disable": "down", "disabled": "down", "shutdown": "down"}, "")
        out["poe"] = choice(v.get("poe"), "PoE", {"enable": "enable", "enabled": "enable", "on": "enable", "disable": "disable", "off": "disable", "never": "disable"}, "")
        out["portfast"] = _truthy(v.get("portfast"))
    except Invalid as e:
        errors.append(str(e))
    return out, errors, []


def cisco_commands(p):
    c = ["configure terminal", f"interface {p['interface']}"]
    if p.get("description"):
        c.append(f" description {p['description']}")
    if p.get("mode"):
        c.append(f" switchport mode {p['mode']}")
    if p.get("vlan") and p.get("mode") == "access":
        c.append(f" switchport access vlan {p['vlan']}")
    if p.get("voice_vlan"):
        c.append(f" switchport voice vlan {p['voice_vlan']}")
    if p.get("portfast"):
        c.append(" spanning-tree portfast")
    if p.get("poe") == "enable":
        c.append(" power inline auto")
    elif p.get("poe") == "disable":
        c.append(" power inline never")
    if p.get("admin") == "up":
        c.append(" no shutdown")
    elif p.get("admin") == "down":
        c.append(" shutdown")
    c += [" exit", "end"]
    return c


def norm_meraki(ctx):
    data, v = _inputs(ctx)
    errors, out = [], {}
    try:
        port = _s(v.get("port")) or _s(data.get("Port")) or _s(data.get("port"))
        if not port.isdigit() or not (1 <= int(port) <= 52):
            raise Invalid("Port number must be between 1 and 52")
        out["port"] = int(port)
        if _s(v.get("port_type")):
            out["type"] = choice(v.get("port_type"), "Port type", {"access": "access", "trunk": "trunk"})
        out["vlan"] = vlan_num(v.get("vlan") or data.get("VLAN"), "VLAN", required=False)
        out["voice_vlan"] = vlan_num(v.get("voice_vlan"), "Voice VLAN", required=False)
        nm = safe_text(v.get("name") or v.get("description") or data.get("Description"), "Port name")
        if nm:
            out["name"] = nm
        en = choice(v.get("enabled") or v.get("admin_state"), "Enabled", {"1": "yes", "yes": "yes", "true": "yes", "up": "yes", "enable": "yes", "enabled": "yes",
                                                                        "0": "no", "no": "no", "false": "no", "down": "no", "disable": "no", "disabled": "no"}, "")
        if en:
            out["enabled"] = en == "yes"
        poe = choice(v.get("poe"), "PoE", {"enable": "yes", "enabled": "yes", "yes": "yes", "on": "yes", "1": "yes", "disable": "no", "off": "no", "no": "no", "0": "no"}, "")
        if poe:
            out["poeEnabled"] = poe == "yes"
    except Invalid as e:
        errors.append(str(e))
    body = {k: out[k] for k in ("type", "vlan", "voiceVlan", "name", "enabled", "poeEnabled") if k in out}
    if "voice_vlan" in out and out["voice_vlan"]:
        body["voiceVlan"] = out.pop("voice_vlan")
    if "vlan" in body and body["vlan"] is None:
        body.pop("vlan")
    if len(body) == 0 and not errors:
        errors.append("Nothing to change: give a VLAN, name, enabled state or PoE setting")
    return {"port": out.get("port"), "body": body}, errors, []


def norm_mist(ctx):
    data, v = _inputs(ctx)
    errors, out = [], {}
    try:
        pid = (_s(v.get("port_id")) or _s(v.get("interface")) or _s(data.get("Port")) or _s(data.get("port"))).lower()
        if not _MIST_PORT_RE.match(pid):
            raise Invalid("Port ID must look like ge-0/0/12")
        out["port_id"] = pid
        prof = safe_name(v.get("port_profile"), "Port profile", _NAME_RE, required=False)
        if prof:
            out["usage"] = prof
        vlan = vlan_num(v.get("vlan") or data.get("VLAN"), "VLAN", required=False)
        if vlan:
            out["vlan"] = vlan
        d = safe_text(v.get("description") or data.get("Description"), "Description")
        if d:
            out["description"] = d
        adm = choice(v.get("admin_state") or v.get("enabled"), "Admin state", {"up": "up", "enable": "up", "enabled": "up", "1": "up", "yes": "up",
                                                                               "down": "down", "disable": "down", "disabled": "down", "0": "down", "no": "down"}, "")
        if adm:
            out["disabled"] = adm == "down"
        poe = choice(v.get("poe"), "PoE", {"enable": "yes", "on": "yes", "yes": "yes", "disable": "no", "off": "no", "no": "no"}, "")
        if poe:
            out["poe_disabled"] = poe == "no"
        if len(out) == 1:
            errors.append("Nothing to change: give a port profile, VLAN, description, admin state or PoE setting")
    except Invalid as e:
        errors.append(str(e))
    return out, errors, []


def _member(ip, port):
    ip = _s(ip)
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        raise Invalid(f"Pool member '{ip[:40]}' is not a valid IP address")
    return f"{a}:{port_num(port, 'Pool member port')}" if a.version == 4 else f"{a}.{port_num(port, 'Pool member port')}"


def norm_f5(ctx):
    data, v = _inputs(ctx)
    errors, out = [], {}
    try:
        out["partition"] = safe_name(v.get("partition"), "Partition", _ZONE_RE, required=False) or "Common"
        vip_name = _s(v.get("vip_name")) or re.sub(r"[^A-Za-z0-9._-]+", "-", _s(data.get("app"))).strip("-")
        out["vip_name"] = safe_name(vip_name, "VIP name")
        vip = _s(v.get("vip_address")) or _s(data.get("vip"))
        try:
            out["vip_address"] = str(ipaddress.ip_address(vip))
        except ValueError:
            raise Invalid("VIP address must be a valid IPv4 or IPv6 address")
        port = _s(v.get("vip_port")) or _s(data.get("port"))
        pm = re.search(r"\d+", port)
        out["vip_port"] = port_num(pm.group(0) if pm and "/" not in port else port, "VIP port")
        proto = (_s(v.get("protocol")) or _s(data.get("protocol")) or "tcp").lower()
        out["protocol"] = "udp" if proto.startswith("udp") else ("tcp" if proto.startswith(("tcp", "http")) else choice(proto, "Protocol", {"tcp": "tcp", "udp": "udp"}))
        out["pool_name"] = safe_name(v.get("pool_name"), "Pool name", required=False) or f"{out['vip_name']}-pool"
        members = []
        if _s(v.get("pool_members")):
            for tok in [t for t in re.split(r"[,\s]+", _s(v.get("pool_members"))) if t]:
                if _CTRL_RE.search(tok):
                    raise Invalid("Pool members contain control characters")
                if tok.startswith("["):
                    mm = re.match(r"^\[([^\]]+)\][:.](\d+)$", tok)
                else:
                    mm = re.match(r"^([0-9.]+):(\d+)$", tok) or re.match(r"^([0-9A-Fa-f:.]+)\.(\d+)$", tok)
                if not mm:
                    raise Invalid(f"Pool member '{tok[:40]}' must look like ip:port")
                members.append(_member(mm.group(1), mm.group(2)))
        elif isinstance(data.get("members"), list):
            for r in data["members"]:
                if isinstance(r, dict):
                    members.append(_member(r.get("ip"), r.get("port")))
        if not members:
            raise Invalid("At least one pool member (ip:port) is required")
        if len(members) > 64:
            raise Invalid("Too many pool members (max 64)")
        out["members"] = members
        health = (_s(v.get("health_monitor")) or _s(data.get("health")) or "tcp").lower()
        hmap = {"http": "http", "https": "https", "tcp": "tcp", "gateway_icmp": "gateway_icmp", "icmp": "gateway_icmp", "ping": "gateway_icmp"}
        mon = next((hmap[k] for k in hmap if k in health), None)
        if not mon:
            raise Invalid("Health monitor must be http, https, tcp or gateway_icmp")
        out["monitor"] = mon
        out["snat"] = choice(v.get("snat") or v.get("snat_pool"), "SNAT", {"automap": "automap", "none": "none"}, "automap")
        if out["snat"] == "snatpool" or _s(v.get("snat_pool")).lower() == "snatpool":
            raise Invalid("SNAT pools are not supported by automatic fulfillment; this request will be handled manually")
    except Invalid as e:
        errors.append(str(e))
    return out, errors, []


def f5_payloads(p):
    part = p["partition"]
    pool = {"name": p["pool_name"], "partition": part, "monitor": f"/{part}/{p['monitor']}",
            "members": [{"name": m} for m in p["members"]]}
    dest = f"/{part}/{p['vip_address']}:{p['vip_port']}"
    vip = {"name": p["vip_name"], "partition": part, "destination": dest, "ipProtocol": p["protocol"],
           "pool": f"/{part}/{p['pool_name']}",
           "profiles": [{"name": "udp" if p["protocol"] == "udp" else "tcp"}]}
    if p["snat"] == "automap":
        vip["sourceAddressTranslation"] = {"type": "automap"}
    else:
        vip["sourceAddressTranslation"] = {"type": "none"}
    return pool, vip


# ====================================================================== connections (reuse saved creds)
class NoConnection(RuntimeError):
    pass


def _asset_conn(asset: dict[str, Any], methods: tuple[str, ...]) -> dict[str, Any]:
    """Saved Config-backup connection + credential for this asset. Host is always the CMDB asset IP (anti-SSRF)."""
    from . import netcfg
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (asset["id"],), one=True)
    host = _s(asset.get("ip"))
    if not host:
        raise NoConnection(f"{asset.get('name') or 'device'} has no management IP in the CMDB")
    method = None
    creds: dict[str, Any] = {}
    verify = False
    port = None
    if t:
        verify = bool(t.get("verify_tls"))
        port = t.get("port")
        if t.get("method") in methods:
            creds = netcfg._creds(t) or {}
            method = t.get("method")
    if not creds:
        for m in methods:
            dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method=?", (asset["id"], m), one=True)
            if dc:
                from .. import scanner
                creds = scanner._dec(dc["creds_enc"]) or {}
                creds.setdefault("api_key", creds.get("key") or creds.get("token"))
                method = m
                port = port or dc.get("port")
                verify = bool(dc.get("verify_tls"))
                break
    if not creds:
        raise NoConnection(f"no saved {'/'.join(m.upper() for m in methods)} credential for {asset.get('name') or 'device'}")
    return {"host": host, "port": port, "verify": verify, "creds": creds, "method": method, "name": asset.get("name") or host}


def _http(verify: bool) -> httpx.Client:
    kw = {"transport": HTTP_TRANSPORT} if HTTP_TRANSPORT is not None else {}
    return httpx.Client(timeout=HTTP_TIMEOUT, verify=bool(verify), follow_redirects=False, **kw)


def _base(c, default_port=443) -> str:
    h = c["host"]
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return f"https://{h}:{c.get('port') or default_port}"


def _ssh(c, commands: list[str]) -> str:
    cr = c["creds"]
    if not (cr.get("username") and cr.get("password")):
        raise NoConnection(f"no saved SSH login for {c['name']}")
    if SSH_RUNNER is not None:
        return SSH_RUNNER(c["host"], c.get("port") or cr.get("port") or 22, cr["username"], cr["password"], commands)
    return _ssh_shell(c["host"], c.get("port") or cr.get("port") or 22, cr["username"], cr["password"], commands)


def _ssh_shell(host, port, user, pw, commands) -> str:
    """Interactive SSH config session with pinned host keys (same pinning as config backup)."""
    import time
    import paramiko
    from .. import sshpin
    cl = paramiko.SSHClient()
    sshpin.apply(cl, host, port or 22)
    sshpin.connect(cl, host, port or 22, username=user, password=pw, timeout=15, allow_agent=False, look_for_keys=False)
    try:
        ch = cl.invoke_shell(width=250, height=1000)
        out = ""
        def drain(wait=1.5):
            nonlocal out
            end = time.monotonic() + wait
            while time.monotonic() < end:
                if ch.recv_ready():
                    out += ch.recv(65535).decode(errors="replace")
                    end = time.monotonic() + 0.5
                else:
                    time.sleep(0.1)
        drain(2.0)
        for cmd in commands:
            ch.send(cmd + "\n")
            drain(1.5)
        return out.replace("\r", "")
    finally:
        cl.close()


def _scrub(text: str, c: Optional[dict] = None) -> str:
    t = str(text or "")
    if c:
        for k in ("password", "api_key", "secret", "token", "key"):
            v = (c.get("creds") or {}).get(k)
            if isinstance(v, str) and len(v) >= 4:
                t = t.replace(v, "***")
    return t[:2000]


# ====================================================================== push target resolution (controller guardrail)
def resolve_target(ctx: dict[str, Any], vendor: str) -> dict[str, Any]:
    """Decide where a change is pushed. Never returns the managed firewall itself for controller-managed assets."""
    asset = ctx.get("asset")
    if not asset:
        return {"mode": "manual", "reason": "No target device was selected; fulfilled manually", "label": "Manual (no target device)"}
    prof = cf.detect_asset_profile(asset)
    name = asset.get("name") or f"asset #{asset['id']}"
    if prof["management_mode"] == "standalone" and not prof["direct_push_blocked"]:
        return {"mode": "standalone", "asset": asset, "label": f"Push directly to standalone device {name}"}
    ctrl = prof.get("controller") or {}
    clabel = cf.CONTROLLER_LABELS.get(ctrl.get("type") or "", ctrl.get("type") or "controller")
    if prof.get("force_manual") or not ctrl.get("connected"):
        return {"mode": "manual", "reason": f"Managed by {clabel} — apply via the controller, not directly to the device (controller not connected)",
                "label": f"Manual — managed by {clabel} (controller not connected)"}
    ctype = (ctrl.get("type") or "").lower()
    expected = {"paloalto": "panorama", "fortigate": "fortimanager"}.get(vendor)
    if vendor not in ("paloalto", "fortigate") or ctype != expected:
        return {"mode": "manual", "reason": f"Managed by {clabel} — apply via the controller, not directly to the device (no automatic controller driver for this combination)",
                "label": f"Manual — managed by {clabel}"}
    rows = q("SELECT * FROM assets WHERE id=?", (int(ctrl["asset_id"]),))
    if not rows:
        return {"mode": "manual", "reason": f"Managed by {clabel} — controller record not found; apply via the controller", "label": f"Manual — managed by {clabel}"}
    scope = _s(ctrl.get("scope"))
    return {"mode": "controller", "asset": rows[0], "controller_type": ctype, "scope": scope, "controller_name": rows[0].get("name"),
            "label": ""}


def _scope_panorama(scope: str, form_dg: str) -> str:
    s = form_dg or scope
    s = re.sub(r"^(?:dg|device[- ]group)\s*[:=]\s*", "", s, flags=re.I).strip()
    return s


def _scope_fmg(scope: str, form_scope: str) -> tuple[str, str]:
    s = form_scope or scope
    s = re.sub(r"^(?:adom|package|policy package)\s*[:=]\s*", "", s, flags=re.I).strip()
    parts = [p.strip() for p in re.split(r"\s*(?:/|\||,|;)\s*", s) if p.strip()]
    parts = [re.sub(r"^(?:adom|package|policy package)\s*[:=]\s*", "", p, flags=re.I) for p in parts]
    if len(parts) == 1:
        return parts[0], "default"
    if len(parts) >= 2:
        return parts[0], parts[1]
    return "", ""


# ====================================================================== vendor executors
def _pan_key(c):
    k = c["creds"].get("api_key")
    if not k:
        raise NoConnection(f"no saved PAN-OS API key for {c['name']}")
    return k


def exec_panos(plan, tgt):
    dg = None
    if tgt["mode"] == "controller":
        dg = _scope_panorama(tgt.get("scope", ""), plan.get("device_group", ""))
        if not dg:
            raise NoConnection("Panorama device group is not set (controller scope)")
        safe_name(dg, "Device group", _ZONE_RE)
        conn_asset = tgt["asset"]
    else:
        conn_asset = tgt["asset"]
    c = _asset_conn(conn_asset, ("api",))
    key = _pan_key(c)
    if dg:
        rules_xp = f"/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{dg}']/pre-rulebase/security/rules"
        obj_xp = f"/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{dg}']"
    else:
        rules_xp = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules"
        obj_xp = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
    results = []
    with _http(c["verify"]) as h:
        def call(params):
            r = h.post(f"{_base(c)}/api/", data=params, headers={"X-PAN-KEY": key})
            txt = r.text or ""
            ok = r.status_code == 200 and re.search(r"<response[^>]*status=['\"]success['\"]", txt) is not None
            return ok, r.status_code, txt
        for r in plan["rules"]:
            svc = panos_service_calls(r)
            xml = panos_rule_xml(r)
            if svc:
                ok, st, txt = call({"type": "config", "action": "set", "xpath": f"{obj_xp}/service", "element": f'<entry name="{_xe(svc[0])}">{svc[1]}</entry>'})
                results.append({"step": f"create service {svc[0]}", "ok": ok, "http": st})
                if not ok:
                    return False, results, _scrub(txt, c)
                xml = xml.replace("<service><member>application-default</member></service>", f"<service><member>{_xe(svc[0])}</member></service>")
            ok, st, txt = call({"type": "config", "action": "set", "xpath": rules_xp, "element": xml})
            results.append({"step": f"create rule {r['name']}", "ok": ok, "http": st})
            if not ok:
                return False, results, _scrub(txt, c)
        if plan.get("commit"):
            if dg:
                ok, st, txt = call({"type": "commit", "cmd": "<commit></commit>"})
                results.append({"step": "commit on Panorama", "ok": ok, "http": st})
                if ok:
                    ok, st, txt = call({"type": "commit", "action": "all", "cmd": f"<commit-all><shared-policy><device-group><entry name=\"{_xe(dg)}\"/></device-group></shared-policy></commit-all>"})
                    results.append({"step": f"push to device group {dg}", "ok": ok, "http": st})
            else:
                ok, st, txt = call({"type": "commit", "cmd": "<commit></commit>"})
                results.append({"step": "commit", "ok": ok, "http": st})
            if not ok:
                return False, results, _scrub(txt, c)
    return True, results, None


def panos_preview_calls(plan, tgt):
    dg = _scope_panorama(tgt.get("scope", ""), plan.get("device_group", "")) if tgt["mode"] == "controller" else None
    where = f"Panorama device-group '{dg or '(not set)'}' pre-rulebase" if dg is not None else "vsys1 rulebase"
    calls = []
    for r in plan["rules"]:
        svc = panos_service_calls(r)
        if svc:
            calls.append(f"POST /api/?type=config&action=set  (service object {svc[0]}) element: <entry name=\"{svc[0]}\">{svc[1]}</entry>")
        xml = panos_rule_xml(r)
        if svc:
            xml = xml.replace("<service><member>application-default</member></service>", f"<service><member>{svc[0]}</member></service>")
        calls.append(f"POST /api/?type=config&action=set  ({where}) element: {xml}")
    if plan.get("commit"):
        calls.append("POST /api/?type=commit" + (f"  then commit-all to device group {dg}" if dg else ""))
    else:
        calls.append("(no commit: change stays in the candidate configuration for an engineer to commit)")
    return calls


def _fgt_token(c):
    k = c["creds"].get("api_key")
    if not k:
        raise NoConnection(f"no saved FortiGate API token for {c['name']}")
    return k


def exec_fortigate(plan, tgt):
    results = []
    if tgt["mode"] == "controller":
        adom, pkg = _scope_fmg(tgt.get("scope", ""), plan.get("scope", ""))
        if not adom:
            raise NoConnection("FortiManager ADOM is not set (controller scope)")
        safe_name(adom, "ADOM", _ZONE_RE)
        safe_name(pkg, "Policy package", _NAME_RE)
        c = _asset_conn(tgt["asset"], ("api",))
        cr = c["creds"]
        with _http(c["verify"]) as h:
            sess = {"v": None}
            def rpc(method, url, data=None, extra=None):
                p = {"url": url}
                if data is not None:
                    p["data"] = data
                if extra:
                    p.update(extra)
                body = {"method": method, "params": [p], "id": 1}
                if sess["v"]:
                    body["session"] = sess["v"]
                r = h.post(f"{_base(c)}/jsonrpc", json=body)
                try:
                    j = r.json()
                except ValueError:
                    j = {}
                st = ((j.get("result") or [{}])[0].get("status") or {}) if isinstance(j, dict) else {}
                return r.status_code == 200 and st.get("code") == 0, st, j
            if not (cr.get("username") and cr.get("password")):
                raise NoConnection(f"no saved FortiManager login for {c['name']}")
            r = h.post(f"{_base(c)}/jsonrpc", json={"method": "exec", "params": [{"url": "/sys/login/user", "data": {"user": cr["username"], "passwd": cr["password"]}}], "id": 1})
            j = r.json() if r.status_code == 200 else {}
            sess["v"] = j.get("session")
            if not sess["v"]:
                return False, [{"step": "FortiManager login", "ok": False}], "FortiManager login failed"
            try:
                for rl in plan["rules"]:
                    objs, pol = fgt_objects(rl)
                    for path, payload in objs:
                        ok, st, _ = rpc("add", f"/pm/config/adom/{quote(adom)}/obj/{path}", payload)
                        if not ok and st.get("code") not in (-2, -6, -10131):   # already exists is fine
                            results.append({"step": f"object {payload['name']}", "ok": False, "status": st.get("message")})
                            return False, results, f"FortiManager object create failed: {st.get('message')}"
                        results.append({"step": f"object {payload['name']}", "ok": True})
                    ok, st, _ = rpc("add", f"/pm/config/adom/{quote(adom)}/pkg/{quote(pkg)}/firewall/policy", pol)
                    results.append({"step": f"policy {pol['name']} in {adom}/{pkg}", "ok": ok})
                    if not ok:
                        return False, results, f"FortiManager policy create failed: {st.get('message')}"
            finally:
                try:
                    rpc("exec", "/sys/logout")
                except Exception:
                    pass
        return True, results, None

    c = _asset_conn(tgt["asset"], ("api",))
    tok = _fgt_token(c)
    hdr = {"Authorization": f"Bearer {tok}"}
    with _http(c["verify"]) as h:
        for rl in plan["rules"]:
            objs, pol = fgt_objects(rl)
            vd = {"vdom": rl["vdom"]}
            for path, payload in objs:
                r = h.post(f"{_base(c)}/api/v2/cmdb/{path}", params=vd, json=payload, headers=hdr)
                exists = r.status_code == 500 and "-5" in (r.text or "")[:300]
                if r.status_code != 200 and not exists:
                    results.append({"step": f"object {payload['name']}", "ok": False, "http": r.status_code})
                    return False, results, f"FortiGate object create failed (HTTP {r.status_code})"
                results.append({"step": f"object {payload['name']}", "ok": True, "existed": exists})
            r = h.post(f"{_base(c)}/api/v2/cmdb/firewall/policy", params=vd, json=pol, headers=hdr)
            results.append({"step": f"policy {pol['name']} (VDOM {rl['vdom']})", "ok": r.status_code == 200, "http": r.status_code})
            if r.status_code != 200:
                return False, results, f"FortiGate policy create failed (HTTP {r.status_code})"
    return True, results, None


def fortigate_preview_calls(plan, tgt):
    calls = []
    if tgt["mode"] == "controller":
        adom, pkg = _scope_fmg(tgt.get("scope", ""), plan.get("scope", ""))
        for rl in plan["rules"]:
            objs, pol = fgt_objects(rl)
            for path, payload in objs:
                calls.append(f"JSON-RPC add /pm/config/adom/{adom or '(not set)'}/obj/{path}  data: {json.dumps(payload)}")
            calls.append(f"JSON-RPC add /pm/config/adom/{adom or '(not set)'}/pkg/{pkg}/firewall/policy  data: {json.dumps(pol)}")
        calls.append("(install to devices is left to the FortiManager operator)")
        return calls
    for rl in plan["rules"]:
        objs, pol = fgt_objects(rl)
        for path, payload in objs:
            calls.append(f"POST /api/v2/cmdb/{path}?vdom={rl['vdom']}  {json.dumps(payload)}")
        calls.append(f"POST /api/v2/cmdb/firewall/policy?vdom={rl['vdom']}  {json.dumps(pol)}")
    return calls


def exec_pfsense(plan, tgt):
    c = _asset_conn(tgt["asset"], ("api",))
    cr = c["creds"]
    hdr = {}
    if cr.get("api_key"):
        hdr["X-API-Key"] = cr["api_key"]
    auth = (cr["username"], cr["password"]) if cr.get("username") and cr.get("password") else None
    if not hdr and not auth:
        raise NoConnection(f"no saved pfSense API credential for {c['name']}")
    results = []
    with _http(c["verify"]) as h:
        for rl in plan["rules"]:
            p = pfsense_payload(rl)
            r = h.post(f"{_base(c)}/api/v2/firewall/rule", json=p, headers=hdr, auth=auth)
            results.append({"step": f"add rule on {rl['interface']}", "ok": r.status_code in (200, 201), "http": r.status_code})
            if r.status_code not in (200, 201):
                return False, results, f"pfSense rule create failed (HTTP {r.status_code})"
    return True, results, None


def exec_junos(plan, tgt):
    c = _asset_conn(tgt["asset"], ("ssh",))
    cmds = ["configure"] + junos_commands(plan["rules"]) + ["commit and-quit"]
    out = _ssh(c, cmds)
    bad = re.search(r"(syntax error|unknown command|error:|commit failed)", out or "", re.I)
    ok = not bad and "commit complete" in (out or "").lower()
    return ok, [{"step": "stage security policy and commit", "ok": ok}], None if ok else "Junos did not confirm the commit" + (f": {bad.group(0)}" if bad else "")


def exec_cisco(plan, tgt):
    c = _asset_conn(tgt["asset"], ("ssh",))
    cmds = cisco_commands(plan)
    out = _ssh(c, cmds)
    bad = re.search(r"(% ?Invalid input|% ?Incomplete command|% ?Ambiguous command|Command authorization failed|Invalid input detected)", out or "", re.I)
    return (not bad), [{"step": f"configure {plan['interface']}", "ok": not bad, "commands": cmds}], None if not bad else f"Switch rejected a command: {bad.group(0)}"


_ORG_CONN_SQL = {
    "mk_connections": "SELECT * FROM mk_connections WHERE scope_key=? AND enabled=1",
    "mist_connections": "SELECT * FROM mist_connections WHERE scope_key=? AND enabled=1",
}


def _org_conn(table, asset, extra=""):
    sql = _ORG_CONN_SQL.get(table)
    if not sql:
        raise ValueError(f"Unsupported connection table: {table}")
    oid = asset.get("org_id")
    keys = [f"org:{int(oid)}"] if oid is not None else []
    keys.append("platform")
    for k in keys:
        r = q(sql, (k,), one=True)
        if r:
            return r
    return None


def _meraki_conn(asset):
    from . import meraki
    c = _org_conn("mk_connections", asset)
    dev = q("SELECT serial FROM mk_devices WHERE asset_id=? AND present=1 ORDER BY conn_id LIMIT 1", (asset["id"],), one=True)
    serial = (dev or {}).get("serial") or _s(asset.get("serial"))
    if not c:
        raise NoConnection("no enabled Meraki Dashboard connection for this organization")
    key = meraki.secrets_of(c).get("api_key", "")
    if not key:
        raise NoConnection("the Meraki Dashboard connection has no API key")
    if not serial or not re.match(r"^[A-Z0-9-]{4,20}$", serial.upper()):
        raise NoConnection("the switch has no Meraki serial number recorded")
    base = meraki.mc.normalize_base(c.get("base_url") or meraki.mc.DEFAULT_BASE, allow_loopback=meraki.allow_loopback()) if hasattr(meraki, "mc") else (c.get("base_url") or "https://api.meraki.com/api/v1")
    return base.rstrip("/"), key, serial.upper()


def exec_meraki(plan, tgt):
    base, key, serial = _meraki_conn(tgt["asset"])
    kw = {"transport": MERAKI_TRANSPORT} if MERAKI_TRANSPORT is not None else {}
    with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False, **kw) as h:
        r = h.put(f"{base}/devices/{serial}/switch/ports/{plan['port']}", json=plan["body"],
                  headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
    ok = r.status_code == 200
    return ok, [{"step": f"update Meraki port {plan['port']}", "ok": ok, "http": r.status_code}], None if ok else f"Meraki port update failed (HTTP {r.status_code})"


def _mist_conn(asset):
    from . import juniper_mist as jm
    c = _org_conn("mist_connections", asset)
    if not c:
        raise NoConnection("no enabled Juniper Mist connection for this organization")
    tok = jm.secrets_of(c).get("token") or jm.secrets_of(c).get("api_key") or ""
    if not tok:
        raise NoConnection("the Juniper Mist connection has no API token")
    dev = q("SELECT remote_id FROM mist_devices WHERE conn_id=? AND asset_id=? AND present=1 LIMIT 1", (c["id"], asset["id"]), one=True)
    if not dev:
        raise NoConnection("the switch is not linked to a Juniper Mist device")
    site = _s(asset.get("controller_scope"))
    return jm, c, tok, dev["remote_id"], site


def exec_mist(plan, tgt):
    jm, c, tok, dev_id, site = _mist_conn(tgt["asset"])
    if not re.match(r"^[0-9a-fA-F-]{36}$", site or ""):
        raise NoConnection("the Mist site for this switch is not recorded (controller scope)")
    base = jm.resolve_base(c.get("region") or "global01", c.get("base_url") or "")
    body = {"port_config": {plan["port_id"]: {k: v for k, v in plan.items() if k != "port_id"}}}
    kw = {"transport": MIST_TRANSPORT} if MIST_TRANSPORT is not None else {}
    with httpx.Client(timeout=HTTP_TIMEOUT, verify=bool(c.get("verify_tls", 1)), follow_redirects=False, **kw) as h:
        r = h.put(f"{base.rstrip('/')}/api/v1/sites/{site}/devices/{dev_id}", json=body, headers={"Authorization": f"Token {tok}"})
    ok = r.status_code == 200
    return ok, [{"step": f"update Mist port {plan['port_id']}", "ok": ok, "http": r.status_code}], None if ok else f"Mist port update failed (HTTP {r.status_code})"


def exec_f5(plan, tgt):
    c = _asset_conn(tgt["asset"], ("api",))
    cr = c["creds"]
    if not (cr.get("username") and cr.get("password")):
        raise NoConnection(f"no saved F5 API login for {c['name']}")
    pool, vip = f5_payloads(plan)
    results = []
    with _http(c["verify"]) as h:
        r = h.post(f"{_base(c)}/mgmt/shared/authn/login", json={"username": cr["username"], "password": cr["password"], "loginProviderName": "tmos"})
        token = ((r.json() if r.status_code == 200 else {}) or {}).get("token", {}).get("token")
        auth = {"X-F5-Auth-Token": token} if token else {}
        kw = {} if token else {"auth": (cr["username"], cr["password"])}
        r = h.post(f"{_base(c)}/mgmt/tm/ltm/pool", json=pool, headers=auth, **kw)
        results.append({"step": f"create pool {pool['name']}", "ok": r.status_code in (200, 201), "http": r.status_code})
        if r.status_code not in (200, 201):
            return False, results, f"F5 pool create failed (HTTP {r.status_code})"
        r = h.post(f"{_base(c)}/mgmt/tm/ltm/virtual", json=vip, headers=auth, **kw)
        results.append({"step": f"create virtual server {vip['name']}", "ok": r.status_code in (200, 201), "http": r.status_code})
        if r.status_code not in (200, 201):
            return False, results, f"F5 virtual server create failed (HTTP {r.status_code}); pool {pool['name']} was created and may need cleanup"
    return True, results, None


# ====================================================================== handler factory
NORMS = {}


def _manual(reason, label=None):
    return {"ok": False, "manual": True, "summary": f"Manual fulfillment: {reason}", "error": None,
            "management_mode": "manual", "push_target": label or f"Manual — {reason}"}


def make_handler(item_key: str, vendor: str, norm_fn, exec_fn, preview_calls_fn, label: str, cloud: bool = False):
    def target(ctx):
        asset = ctx.get("asset")
        if cloud:
            if not asset:
                return {"mode": "manual", "reason": "No target switch was selected; fulfilled manually", "label": "Manual (no target switch)"}
            return {"mode": "controller", "asset": asset, "label": f"Push via {label} for switch {asset.get('name')}"}
        t = resolve_target(ctx, vendor)
        if item_key != "fw_rule" and t["mode"] == "controller":
            return {"mode": "manual", "reason": "Managed by a controller — apply via the controller, not directly to the device", "label": "Manual — controller-managed"}
        return t

    def build(ctx):
        plan, errors, warnings = norm_fn(ctx)
        return plan, errors, warnings

    def validate(ctx):
        _, errors, _ = build(ctx)
        return errors

    def preview(ctx):
        plan, errors, warnings = build(ctx)
        t = target(ctx)
        out: dict[str, Any] = {"warnings": warnings, "validation_errors": errors}
        if t["mode"] == "manual":
            out.update({"summary": f"Manual fulfillment: {t['reason']}", "management_mode": "manual", "push_target": t["label"], "manual_reason": t["reason"]})
            return out
        lbl = t["label"]
        if t["mode"] == "controller" and vendor == "paloalto":
            dg = _scope_panorama(t.get("scope", ""), plan.get("device_group", ""))
            lbl = f"Push via Panorama controller {t['controller_name']} (Device Group: {dg or 'not set'})"
            if not dg:
                errors = errors + ["Panorama device group is not set for this firewall"]
        elif t["mode"] == "controller" and vendor == "fortigate":
            adom, pkg = _scope_fmg(t.get("scope", ""), plan.get("scope", ""))
            lbl = f"Push via FortiManager controller {t['controller_name']} (ADOM: {adom or 'not set'}, Policy package: {pkg})"
            if not adom:
                errors = errors + ["FortiManager ADOM is not set for this firewall"]
        out["push_target"] = lbl
        out["management_mode"] = t["mode"]
        try:
            out["commands"] = preview_calls_fn(plan, t)
        except Exception as e:  # preview must never break submit
            out["commands"] = []
            errors = errors + [f"Preview could not be built: {type(e).__name__}"]
        out["plan"] = plan
        if errors:
            out["validation_errors"] = errors
            out["summary"] = f"{lbl}. Cannot auto-fulfill until fixed: " + "; ".join(errors)
        else:
            out["summary"] = f"{lbl}. " + "; ".join(warnings) if warnings else lbl
        return out

    def execute(ctx):
        # Defense in depth: catfulfill only calls this after the linked change is Approved.
        if ctx.get("change_id"):
            ch = q("SELECT status FROM changes WHERE id=?", (int(ctx["change_id"]),), one=True)
            if not ch or ch["status"] != "Approved":
                return {"ok": False, "summary": "Refused: the change is not approved", "error": "approval required"}
        plan, errors, warnings = build(ctx)
        t = target(ctx)
        if t["mode"] == "manual":
            return _manual(t["reason"], t["label"])
        if errors:
            return {"ok": False, "summary": "Not applied: " + "; ".join(errors), "error": "; ".join(errors)}
        try:
            ok, steps, err = exec_fn(plan, t)
        except NoConnection as e:
            if t["mode"] == "controller" and not cloud:
                cl = "Panorama" if vendor == "paloalto" else "FortiManager"
                return _manual(f"Managed by {cl} — apply via the controller ({e}); never pushed directly to the firewall")
            return _manual(f"{e}; fulfilled manually")
        except httpx.HTTPError as e:
            return {"ok": False, "summary": f"Device connection failed ({type(e).__name__})", "error": f"connection failed ({type(e).__name__})"}
        except Exception as e:
            return {"ok": False, "summary": f"Execution failed ({type(e).__name__})", "error": f"{type(e).__name__}"}
        lbl = preview(ctx).get("push_target")
        if ok:
            return {"ok": True, "summary": f"Applied. {lbl}", "output": {"steps": steps}, "push_target": lbl}
        return {"ok": False, "summary": f"Failed: {err}", "error": err, "output": {"steps": steps}, "push_target": lbl}

    return validate, preview, execute


def F(name, label, typ="text", required=False, placeholder="", options=None, default=None):
    d = {"name": name, "label": label, "type": typ, "required": required}
    if placeholder:
        d["placeholder"] = placeholder
    if options:
        d["options"] = options
    if default is not None:
        d["default"] = default
    return d


_ADDR_HELP = "10.20.0.0/24 or any"
FW_COMMON_TAIL = [F("allow_any_any", "Allow any-to-any (needs justification)", "checkbox")]

FIELDS = {
    ("fw_rule", "paloalto"): [
        F("rule_name", "Rule name", placeholder="allow-web-443"),
        F("source_zone", "Source zone", required=True, placeholder="trust"),
        F("dest_zone", "Destination zone", required=True, placeholder="dmz"),
        F("source", "Source IP / CIDR or any", placeholder=_ADDR_HELP),
        F("destination", "Destination IP / CIDR or any", placeholder="192.0.2.20"),
        F("application", "Application", placeholder="any", default="any"),
        F("service", "Service / port", placeholder="tcp/443 or application-default", default="application-default"),
        F("action", "Action", "dropdown", options=["allow", "deny"]),
        F("log_end", "Log at session end", "checkbox"),
        F("device_group", "Device group (Panorama-managed only)", placeholder="from controller scope"),
        F("commit", "Commit after approval", "checkbox"),
    ] + FW_COMMON_TAIL,
    ("fw_rule", "fortigate"): [
        F("rule_name", "Policy name", placeholder="allow-web-443"),
        F("srcintf", "Incoming interface", required=True, placeholder="port1"),
        F("dstintf", "Outgoing interface", required=True, placeholder="port2"),
        F("source", "Source CIDR / address", placeholder=_ADDR_HELP),
        F("destination", "Destination CIDR / address", placeholder="192.0.2.20"),
        F("service", "Service / port", placeholder="tcp/443 or any"),
        F("action", "Action", "dropdown", options=["accept", "deny"]),
        F("nat", "NAT", "checkbox"),
        F("logtraffic", "Log traffic", "dropdown", options=["all", "utm", "disable"]),
        F("vdom", "VDOM", placeholder="root", default="root"),
        F("adom_package", "ADOM / policy package (FortiManager-managed only)", placeholder="root/default"),
    ] + FW_COMMON_TAIL,
    ("fw_rule", "pfsense"): [
        F("interface", "Interface", required=True, placeholder="wan / lan / opt1"),
        F("protocol", "Protocol", "dropdown", options=["tcp", "udp", "icmp", "any"]),
        F("source", "Source CIDR or any", placeholder=_ADDR_HELP),
        F("destination", "Destination CIDR or any", placeholder="192.0.2.20"),
        F("dest_port", "Destination port", placeholder="443"),
        F("action", "Action", "dropdown", options=["pass", "block", "reject"]),
        F("description", "Description"),
        F("gateway", "Policy gateway (optional)"),
        F("log", "Log matching packets", "checkbox"),
    ] + FW_COMMON_TAIL,
    ("fw_rule", "junos"): [
        F("from_zone", "From zone", required=True, placeholder="trust"),
        F("to_zone", "To zone", required=True, placeholder="untrust"),
        F("rule_name", "Policy name", placeholder="allow-web-443"),
        F("source", "Source address / CIDR", placeholder=_ADDR_HELP),
        F("destination", "Destination address / CIDR", placeholder="192.0.2.20"),
        F("application", "Application (optional)", placeholder="junos-https"),
        F("service", "Application / port", placeholder="tcp/443 or any"),
        F("action", "Action", "dropdown", options=["permit", "deny"]),
        F("log_session", "Log session close", "checkbox"),
    ] + FW_COMMON_TAIL,
    ("switch_port", "cisco_iosxe"): [
        F("interface", "Interface", required=True, placeholder="GigabitEthernet1/0/12"),
        F("mode", "Port mode", "dropdown", options=["access", "trunk"]),
        F("access_vlan", "Access VLAN", placeholder="20"),
        F("voice_vlan", "Voice VLAN (optional)"),
        F("description", "Port description"),
        F("admin_state", "Admin state", "dropdown", options=["up", "down"]),
        F("poe", "PoE", "dropdown", options=["enable", "disable"]),
        F("portfast", "Enable spanning-tree portfast", "checkbox"),
    ],
    ("switch_port", "meraki"): [
        F("port", "Port number", required=True, placeholder="12"),
        F("port_type", "Port type", "dropdown", options=["access", "trunk"]),
        F("enabled", "Enabled", "dropdown", options=["yes", "no"]),
        F("vlan", "VLAN", placeholder="20"),
        F("voice_vlan", "Voice VLAN (optional)"),
        F("name", "Port name"),
        F("poe", "PoE enabled", "dropdown", options=["yes", "no"]),
    ],
    ("switch_port", "mist"): [
        F("port_id", "Port ID", required=True, placeholder="ge-0/0/12"),
        F("port_profile", "Port profile", placeholder="access-corp"),
        F("vlan", "VLAN", placeholder="20"),
        F("description", "Description"),
        F("admin_state", "Admin state", "dropdown", options=["up", "down"]),
        F("poe", "PoE", "dropdown", options=["enable", "disable"]),
    ],
    ("lb_vip", "f5"): [
        F("partition", "Partition", placeholder="Common", default="Common"),
        F("vip_name", "VIP name", placeholder="app-https"),
        F("vip_address", "VIP address (IPv4 / IPv6)"),
        F("vip_port", "VIP port", placeholder="443"),
        F("protocol", "Protocol", "dropdown", options=["tcp", "udp"]),
        F("pool_name", "Pool name"),
        F("pool_members", "Pool members (ip:port, comma-separated)", placeholder="192.0.2.21:8443, 192.0.2.22:8443"),
        F("health_monitor", "Health monitor", "dropdown", options=["http", "https", "tcp", "gateway_icmp"]),
        F("snat", "SNAT", "dropdown", options=["automap", "none"]),
    ],
}


def _cisco_preview(plan, tgt):
    return cisco_commands(plan)


def _meraki_preview(plan, tgt):
    return [f"PUT /devices/{{serial}}/switch/ports/{plan['port']}  {json.dumps(plan['body'])}"]


def _mist_preview(plan, tgt):
    return [f"PUT /api/v1/sites/{{site}}/devices/{{device}}  " + json.dumps({"port_config": {plan['port_id']: {k: v for k, v in plan.items() if k != 'port_id'}}})]


def _f5_preview(plan, tgt):
    pool, vip = f5_payloads(plan)
    return [f"POST /mgmt/tm/ltm/pool  {json.dumps(pool)}", f"POST /mgmt/tm/ltm/virtual  {json.dumps(vip)}"]


def _pfs_preview(plan, tgt):
    return [f"POST /api/v2/firewall/rule  {json.dumps(pfsense_payload(r))}" for r in plan["rules"]]


def _junos_preview(plan, tgt):
    return ["configure"] + junos_commands(plan["rules"]) + ["commit and-quit"]


REGISTRATIONS = [
    ("fw_rule", "paloalto", norm_panos, exec_panos, panos_preview_calls, "PAN-OS", False, ["panos", "paloalto"]),
    ("fw_rule", "fortigate", norm_fortigate, exec_fortigate, fortigate_preview_calls, "FortiGate", False, ["fortigate"]),
    ("fw_rule", "pfsense", norm_pfsense, exec_pfsense, _pfs_preview, "pfSense", False, ["pfsense"]),
    ("fw_rule", "junos", norm_junos, exec_junos, _junos_preview, "Junos SRX", False, ["junos"]),
    ("switch_port", "cisco_iosxe", norm_cisco, exec_cisco, _cisco_preview, "Cisco IOS-XE", False, ["cisco_iosxe", "cisco"]),
    ("switch_port", "meraki", norm_meraki, exec_meraki, _meraki_preview, "Meraki Dashboard", True, ["meraki"]),
    ("switch_port", "mist", norm_mist, exec_mist, _mist_preview, "Juniper Mist", True, ["mist", "juniper_mist"]),
    ("lb_vip", "f5", norm_f5, exec_f5, _f5_preview, "F5 BIG-IP", False, ["f5", "bigip"]),
]


def register_all():
    for key, vendor, nf, ef, pf, label, cloud, aliases in REGISTRATIONS:
        vfn, pfn, xfn = make_handler(key, vendor, nf, ef, pf, label, cloud)
        for a in aliases:
            cf.register_catalog_handler(key, pfn, xfn, vendor_or_os=a, validate_fn=vfn,
                                        form_fields=FIELDS.get((key, vendor)), label=f"{label}")


register_all()
