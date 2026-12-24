"""Cross-Vendor Firewall Rule Hygiene Analyzer (N-07).

Deterministic, read-only rule-hygiene checks across:
  - Palo Alto PAN-OS (XML and set format)
  - Fortinet FortiGate (FortiOS CLI config)
  - Juniper Junos (SRX display set and curly-brace security policies)
  - pfSense (config.xml <filter><rule>)
  - Cisco FTD (FMC/FTD access policy JSON)

Detects:
  - shadowed             earlier enabled rule covers this rule with opposite action
  - redundant            earlier enabled rule covers or duplicates this rule with same action
  - disabled_stale       rule is disabled, has 0 recorded hits, or has been idle >= stale_days
  - overly_permissive    enabled allow rule permitting any -> any traffic
  - exposed_admin_port   enabled allow rule exposing admin ports (22/23/80/3389) from any source
  - missing_logging      enabled rule without session/traffic logging enabled
  - missing_description  enabled rule without a comment or description

Strict-CSP UI (/network/rule-hygiene), formula-safe CSV/JSON exports, and
tenant-scoped Integrator REST API (GET /api/v1/network/rule-hygiene).
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import shlex
from typing import Any, Optional
import xml.etree.ElementTree as _ET

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from ..db import now
from ..main import audit, render, require, user
from . import apiq
from . import fwrules as FW
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")

VENDORS: dict[str, str] = {
    "fortigate": "Fortinet FortiGate",
    "ftd": "Cisco FTD",
    "iosxe": "Cisco IOS-XE",
    "junos": "Juniper Junos",
    "mikrotik": "MikroTik RouterOS",
    "panos": "Palo Alto PAN-OS",
    "pfsense": "pfSense",
    "vyos": "VyOS",
}
VALID_VENDORS = frozenset(VENDORS.keys())

FINDING_TYPES: dict[str, str] = {
    "disabled_stale": "Disabled / stale rule",
    "exposed_admin_port": "Exposed admin port",
    "missing_description": "Missing description",
    "missing_logging": "Missing logging",
    "overly_permissive": "Overly permissive (any-any)",
    "redundant": "Redundant / duplicate rule",
    "shadowed": "Shadowed rule",
}
VALID_FINDING_TYPES = frozenset(FINDING_TYPES.keys())

SEVERITIES = ("critical", "high", "medium", "low")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

ADMIN_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    3389: "RDP",
}

DEFAULT_STALE_DAYS = 90
_UNSPEC_V4 = str(ipaddress.IPv4Address(0))
_ANY_V4_CIDR = f"{_UNSPEC_V4}/0"
_ANY_TOKENS = frozenset({"any", "all", "*", _ANY_V4_CIDR, "::/0", _UNSPEC_V4, "::"})

_SVC_WELL_KNOWN: dict[str, list[tuple[str, int, int]]] = {
    "ssh": [("tcp", 22, 22)],
    "junos-ssh": [("tcp", 22, 22)],
    "telnet": [("tcp", 23, 23)],
    "junos-telnet": [("tcp", 23, 23)],
    "http": [("tcp", 80, 80)],
    "service-http": [("tcp", 80, 80)],
    "junos-http": [("tcp", 80, 80)],
    "https": [("tcp", 443, 443)],
    "service-https": [("tcp", 443, 443)],
    "junos-https": [("tcp", 443, 443)],
    "rdp": [("tcp", 3389, 3389)],
    "ms-rdp": [("tcp", 3389, 3389)],
    "junos-rdp": [("tcp", 3389, 3389)],
    "ftp": [("tcp", 21, 21)],
    "junos-ftp": [("tcp", 21, 21)],
    "smtp": [("tcp", 25, 25)],
    "junos-smtp": [("tcp", 25, 25)],
    "dns": [("tcp", 53, 53), ("udp", 53, 53)],
    "junos-dns-tcp": [("tcp", 53, 53)],
    "junos-dns-udp": [("udp", 53, 53)],
    "ntp": [("udp", 123, 123)],
    "snmp": [("udp", 161, 161)],
    "ldap": [("tcp", 389, 389)],
    "ldaps": [("tcp", 636, 636)],
    "smb": [("tcp", 445, 445)],
    "mysql": [("tcp", 3306, 3306)],
    "mssql": [("tcp", 1433, 1433)],
    "ms-sql": [("tcp", 1433, 1433)],
    "postgresql": [("tcp", 5432, 5432)],
    "winrm": [("tcp", 5985, 5985)],
    "web-browsing": [("tcp", 80, 80)],
    "ssl": [("tcp", 443, 443)],
}

COLS_RULE_HYGIENE = (
    ("finding_id", "Deterministic finding identifier"),
    ("org_id", "Organization ID"),
    ("asset_id", "Firewall asset ID"),
    ("device_name", "Firewall device name"),
    ("vendor", "Vendor key: panos, fortigate, junos, pfsense, ftd"),
    ("vendor_label", "Human-readable vendor name"),
    ("rule_name", "Firewall rule name or identifier"),
    ("rule_position", "1-based position of the rule in the rulebase"),
    ("action", "Normalized rule action: allow or deny"),
    ("enabled", "Whether the rule is enabled"),
    ("finding_type", "Hygiene finding type: shadowed, redundant, disabled_stale, overly_permissive, exposed_admin_port, missing_logging, missing_description"),
    ("finding_label", "Human-readable finding category"),
    ("severity", "Severity: critical, high, medium, low"),
    ("related_rule", "Earlier covering rule name for shadowed or redundant findings"),
    ("detail", "Deterministic plain-English explanation of the rule hygiene issue"),
    ("remediation", "Actionable remediation recommendation"),
)
KEEP_RULE_HYGIENE = tuple(c[0] for c in COLS_RULE_HYGIENE)

_REMEDIATION: dict[str, str] = {
    "shadowed": "Review rule ordering with the earlier covering rule and either reorder, narrow, or remove the unreachable rule through change control.",
    "redundant": "Consolidate or remove the duplicate/subsumed rule through change control to reduce rulebase bloat.",
    "disabled_stale": "Confirm the rule is no longer required and remove it through change control to keep the policy minimal.",
    "overly_permissive": "Restrict source, destination, and service to the minimum required CIDRs and ports following least privilege.",
    "exposed_admin_port": "Restrict remote administration ports (SSH/Telnet/HTTP/RDP) to dedicated management networks, VPN, or jump hosts, and disable cleartext protocols.",
    "missing_logging": "Enable session/traffic logging on this rule so connections are recorded for audit and incident response.",
    "missing_description": "Add a concise business justification or ticket reference in the rule description/comment field.",
}


# ------------------------------------------------------------------ safe XML & helpers

def _safe_parse_xml(xml_text: str):
    """Parse XML safely with stdlib XMLPullParser after rejecting DTD/ENTITY declarations."""
    if not xml_text:
        return None
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return None
    start = xml_text.find("<")
    if start < 0:
        return None
    parser = _ET.XMLPullParser(events=("start", "end"))
    try:
        parser.feed(xml_text[start:])
        root = None
        for ev, elem in parser.read_events():
            if ev == "start" and root is None:
                root = elem
        parser.close()
        return root
    except _ET.ParseError:
        return None


def _csv_safe(val: Any) -> str:
    """Neutralize spreadsheet formula injection characters in CSV exports."""
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _tables() -> set[str]:
    return {r["name"] for r in ten.q_raw("SELECT name FROM sqlite_master WHERE type='table'")}


def _is_any(vals: list[str] | tuple[str, ...]) -> bool:
    if not vals:
        return True
    return any(str(v).strip().lower() in _ANY_TOKENS for v in vals)


def _net_list(v: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        if "-" in s and "/" not in s:
            a, b = s.split("-", 1)
            return list(ipaddress.summarize_address_range(
                ipaddress.ip_address(a.strip()),
                ipaddress.ip_address(b.strip()),
            ))
        return [ipaddress.ip_network(s, strict=False)]
    except ValueError:
        return None


def _resolve_tokens(vals: list[str], objs: dict[str, list[str]], groups: dict[str, list[str]], depth: int = 0) -> list[str]:
    if depth > 6:
        return list(vals)
    out: list[str] = []
    seen: set[str] = set()
    for raw in vals or ["any"]:
        s = str(raw or "").strip()
        if not s:
            continue
        low = s.lower()
        if low in _ANY_TOKENS:
            return ["any"]
        if s in groups:
            for item in _resolve_tokens(groups[s], objs, groups, depth + 1):
                if item == "any":
                    return ["any"]
                if item not in seen:
                    seen.add(item)
                    out.append(item)
        elif s in objs:
            for item in objs[s]:
                it = str(item).strip()
                if it.lower() in _ANY_TOKENS:
                    return ["any"]
                if it and it not in seen:
                    seen.add(it)
                    out.append(it)
        else:
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out or ["any"]


def _svc_ranges(vals: list[str], svcs: dict[str, list[str]]) -> list[tuple[Any, ...]] | None:
    """Resolve service list into [(proto, lo, hi)] or [('?', name)]; None means any service."""
    if not vals:
        return None
    out: list[tuple[Any, ...]] = []
    for raw in vals:
        s = str(raw or "").strip()
        low = s.lower()
        if not low or low in ("any", "all", "*"):
            return None
        if low == "application-default":
            out.append(("?", "application-default"))
            continue
        if s in svcs:
            sub = _svc_ranges(svcs[s], {})
            if sub is None:
                return None
            out.extend(sub)
            continue
        if low in _SVC_WELL_KNOWN:
            out.extend(_SVC_WELL_KNOWN[low])
            continue
        m = re.match(r"^(tcp|udp|sctp)[/_ :-]?(\d+)(?:\s*[-:]\s*(\d+))?$", low)
        if m:
            lo = int(m.group(2))
            hi = int(m.group(3) or lo)
            out.append((m.group(1), min(lo, hi), max(lo, hi)))
            continue
        m = re.match(r"^(\d+)(?:\s*[-:]\s*(\d+))?$", low)
        if m:
            lo = int(m.group(1))
            hi = int(m.group(2) or lo)
            out.append(("any", min(lo, hi), max(lo, hi)))
            continue
        if low in ("icmp", "ping", "all_icmp", "junos-ping") or low.startswith("icmp"):
            out.append(("icmp", 0, 0))
            continue
        out.append(("?", low))
    return out or None


def _zones_cover(a: list[str], b: list[str]) -> bool:
    al = {str(x).strip().lower() for x in (a or ["any"]) if str(x).strip()}
    bl = {str(x).strip().lower() for x in (b or ["any"]) if str(x).strip()}
    if not al or al & _ANY_TOKENS:
        return True
    if not bl or bl & _ANY_TOKENS:
        return False
    return bl <= al


def _addrs_cover(a: list[str], b: list[str]) -> bool:
    if _is_any(a):
        return True
    if _is_any(b):
        return False
    a_lits = {str(x).strip().lower() for x in a}
    a_nets = []
    for x in a:
        nl = _net_list(x)
        if nl:
            a_nets.extend(nl)
    for item in b:
        low = str(item).strip().lower()
        if low in a_lits:
            continue
        bnets = _net_list(item)
        if not bnets:
            return False
        for bn in bnets:
            if not any(an.version == bn.version and bn.subnet_of(an) for an in a_nets):
                return False
    return True


def _svcs_cover(a: list[tuple[Any, ...]] | None, b: list[tuple[Any, ...]] | None) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    for bt in b:
        if bt[0] == "?":
            if bt not in a:
                return False
            continue
        bproto, blo, bhi = bt
        covered = False
        for at in a:
            if at[0] == "?":
                continue
            aproto, alo, ahi = at
            if aproto not in ("any", bproto) and bproto != "any":
                continue
            if alo <= blo and bhi <= ahi:
                covered = True
                break
        if not covered:
            return False
    return True


def _rule_covers(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    return (
        _zones_cover(earlier["from_zones"], later["from_zones"])
        and _zones_cover(earlier["to_zones"], later["to_zones"])
        and _addrs_cover(earlier["src"], later["src"])
        and _addrs_cover(earlier["dst"], later["dst"])
        and _svcs_cover(earlier["ranges"], later["ranges"])
    )


def _matching_admin_ports(ranges: list[tuple[Any, ...]] | None) -> list[tuple[int, str]]:
    if ranges is None:
        return []
    found: dict[int, str] = {}
    for entry in ranges:
        if entry[0] == "?":
            continue
        proto, lo, hi = entry
        if proto not in ("tcp", "any"):
            continue
        for port, label in ADMIN_PORTS.items():
            if lo <= port <= hi:
                found[port] = label
    return sorted(found.items())


def _norm_action(val: Any) -> str:
    s = str(val or "deny").strip().lower()
    if s in ("allow", "accept", "permit", "pass", "trust"):
        return "allow"
    return "deny"


def _setvals(s: str) -> list[str]:
    s = s.strip()
    if s.startswith("["):
        return [x.strip('"') for x in s.strip("[] ").split() if x]
    return [x.strip('"') for x in re.findall(r'"[^"]*"|\S+', s)]


# ------------------------------------------------------------------ vendor parsers

def _xml_members(elem, tag: str) -> list[str]:
    node = elem.find(tag)
    if node is None:
        return ["any"]
    vals = [m.text.strip() for m in node.findall("member") if m.text and m.text.strip()]
    return vals or ["any"]


def parse_panos_xml(text: str) -> list[dict[str, Any]]:
    root = _safe_parse_xml(text)
    if root is None:
        return []
    addrs: dict[str, list[str]] = {}
    groups: dict[str, list[str]] = {}
    svcs: dict[str, list[str]] = {}
    svc_groups: dict[str, list[str]] = {}

    for e in root.iter("address"):
        for a in e.findall("entry"):
            nm = a.get("name")
            v = a.findtext("ip-netmask") or a.findtext("ip-range") or a.findtext("fqdn")
            if nm and v:
                addrs[nm] = [v.strip()]
    for e in root.iter("address-group"):
        for g in e.findall("entry"):
            nm = g.get("name")
            if nm:
                groups[nm] = _xml_members(g, "static")
    for e in root.iter("service"):
        for s in e.findall("entry"):
            nm = s.get("name")
            if not nm:
                continue
            ports: list[str] = []
            for p in ("tcp", "udp"):
                pt = s.findtext(f"protocol/{p}/port")
                if pt:
                    ports.extend(f"{p}/{x.strip()}" for x in pt.split(",") if x.strip())
            if ports:
                svcs[nm] = ports
    for e in root.iter("service-group"):
        for g in e.findall("entry"):
            nm = g.get("name")
            if nm:
                svc_groups[nm] = _xml_members(g, "members")

    out: list[dict[str, Any]] = []
    for rb in root.iter("security"):
        rs = rb.find("rules")
        if rs is None:
            continue
        for r in rs.findall("entry"):
            name = (r.get("name") or f"rule-{len(out) + 1}").strip()
            log_end = (r.findtext("log-end") or "").strip().lower()
            log_start = (r.findtext("log-start") or "").strip().lower()
            log_setting = (r.findtext("log-setting") or "").strip()
            logging_on = (log_end == "yes") or (log_start == "yes") or bool(log_setting)
            desc = (r.findtext("description") or "").strip()
            svc_raw = _xml_members(r, "service")
            app_raw = _xml_members(r, "application")
            eff_svc = app_raw if all(x.lower() == "application-default" for x in svc_raw) else svc_raw
            res_svc = _resolve_tokens(eff_svc, svcs, svc_groups)
            out.append({
                "idx": len(out),
                "position": len(out) + 1,
                "name": name,
                "vendor": "panos",
                "from_zones": _xml_members(r, "from"),
                "to_zones": _xml_members(r, "to"),
                "src": _resolve_tokens(_xml_members(r, "source"), addrs, groups),
                "dst": _resolve_tokens(_xml_members(r, "destination"), addrs, groups),
                "svc": res_svc,
                "ranges": _svc_ranges(res_svc, svcs),
                "action": _norm_action(r.findtext("action") or "allow"),
                "enabled": (r.findtext("disabled") or "no").strip().lower() != "yes",
                "logging": logging_on,
                "description": desc,
                "hit_count": None,
                "last_hit_days": None,
            })
    return out


def parse_panos_set(text: str) -> list[dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    addrs: dict[str, list[str]] = {}
    groups: dict[str, list[str]] = {}
    svcs: dict[str, list[str]] = {}
    order: list[str] = []

    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r'^set (?:.*?\s)?rulebase security rules ("[^"]+"|\S+) (\S+) (.+)$', line)
        if m:
            nm, k, v = m.group(1).strip('"'), m.group(2), m.group(3).strip()
            if nm not in rules:
                rules[nm] = {
                    "name": nm, "from": ["any"], "to": ["any"], "src": ["any"], "dst": ["any"],
                    "svc": ["any"], "app": ["any"], "action": "allow", "enabled": True,
                    "logging": False, "description": "",
                }
                order.append(nm)
            key = {"from": "from", "to": "to", "source": "src", "destination": "dst", "service": "svc", "application": "app"}.get(k)
            if key:
                rules[nm][key] = _setvals(v)
            elif k == "action":
                rules[nm]["action"] = v.strip('"')
            elif k == "disabled":
                rules[nm]["enabled"] = v.strip('"').lower() != "yes"
            elif k in ("log-end", "log-start"):
                if v.strip('"').lower() == "yes":
                    rules[nm]["logging"] = True
            elif k == "log-setting" and v.strip('"'):
                rules[nm]["logging"] = True
            elif k == "description":
                rules[nm]["description"] = v.strip('"')
            continue
        m = re.match(r'^set (?:.*?\s)?address ("[^"]+"|\S+) (ip-netmask|ip-range|fqdn) (\S+)', line)
        if m:
            addrs[m.group(1).strip('"')] = [m.group(3).strip('"')]
            continue
        m = re.match(r'^set (?:.*?\s)?address-group ("[^"]+"|\S+) static (.+)', line)
        if m:
            groups[m.group(1).strip('"')] = _setvals(m.group(2))
            continue
        m = re.match(r'^set (?:.*?\s)?service ("[^"]+"|\S+) protocol (tcp|udp) port (\S+)', line)
        if m:
            svcs[m.group(1).strip('"')] = [f"{m.group(2)}/{x}" for x in m.group(3).strip('"').split(",") if x]

    out: list[dict[str, Any]] = []
    for nm in order:
        r = rules[nm]
        eff_svc = r["app"] if all(x.lower() == "application-default" for x in r["svc"]) else r["svc"]
        res_svc = _resolve_tokens(eff_svc, svcs, {})
        out.append({
            "idx": len(out),
            "position": len(out) + 1,
            "name": nm,
            "vendor": "panos",
            "from_zones": r["from"],
            "to_zones": r["to"],
            "src": _resolve_tokens(r["src"], addrs, groups),
            "dst": _resolve_tokens(r["dst"], addrs, groups),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, svcs),
            "action": _norm_action(r["action"]),
            "enabled": bool(r["enabled"]),
            "logging": bool(r["logging"]),
            "description": r["description"],
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def parse_fortigate(text: str) -> list[dict[str, Any]]:
    raw_rules: list[dict[str, Any]] = []
    addrs: dict[str, list[str]] = {}
    groups: dict[str, list[str]] = {}
    svcs: dict[str, list[str]] = {}
    svc_groups: dict[str, list[str]] = {}
    stack: list[str] = []
    cur: dict[str, Any] | None = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("config "):
            stack.append(line[7:].strip())
            continue
        if line == "end":
            if stack:
                stack.pop()
            cur = None
            continue
        sect = stack[-1] if stack else None
        m = re.match(r'^edit (?:"([^"]+)"|(\S+))$', line)
        if m:
            nm = m.group(1) or m.group(2)
            if sect == "firewall policy":
                cur = {
                    "id": nm, "name": f"policy-{nm}", "from": ["any"], "to": ["any"],
                    "src": ["any"], "dst": ["any"], "svc": ["any"], "action": "deny",
                    "enabled": True, "logging": False, "description": "",
                }
                raw_rules.append(cur)
            else:
                cur = {"_name": nm}
                if sect in ("firewall vip", "firewall vipgrp", "firewall ippool") and nm:
                    addrs.setdefault(nm, [f"vip:{nm}"])
            continue
        if line == "next":
            cur = None
            continue
        m = re.match(r"^set (\S+) (.+)$", line)
        if not (m and cur is not None):
            continue
        k, raw_v = m.group(1), m.group(2).strip()
        vals = _setvals(raw_v)
        if sect == "firewall policy":
            if k == "srcintf":
                cur["from"] = vals
            elif k == "dstintf":
                cur["to"] = vals
            elif k == "srcaddr":
                cur["src"] = vals
            elif k == "dstaddr":
                cur["dst"] = vals
            elif k == "service":
                cur["svc"] = vals
            elif k == "action":
                cur["action"] = vals[0] if vals else "deny"
            elif k == "status":
                cur["enabled"] = (vals[0].lower() != "disable") if vals else True
            elif k == "name" and vals:
                cur["name"] = f"{vals[0]} (id {cur['id']})"
            elif k == "logtraffic" and vals:
                cur["logging"] = vals[0].lower() in ("all", "utm")
            elif k == "comments":
                cur["description"] = raw_v.strip('"').strip()
        elif sect == "firewall address":
            nm = cur.get("_name")
            if nm and k == "subnet" and len(vals) >= 2:
                try:
                    net = ipaddress.IPv4Network(f"{vals[0]}/{vals[1]}", strict=False)
                    addrs[nm] = [str(net)]
                except ValueError:
                    addrs[nm] = [vals[0]]
            elif nm and k == "subnet" and vals:
                addrs[nm] = [vals[0]]
            elif nm and k == "fqdn" and vals:
                addrs[nm] = [vals[0]]
        elif sect == "firewall addrgrp":
            nm = cur.get("_name")
            if nm and k == "member":
                groups[nm] = vals
        elif sect == "firewall service custom":
            nm = cur.get("_name")
            if nm and k == "tcp-portrange":
                svcs.setdefault(nm, []).extend(f"tcp/{x.split(':')[0]}" for x in vals)
            elif nm and k == "udp-portrange":
                svcs.setdefault(nm, []).extend(f"udp/{x.split(':')[0]}" for x in vals)
        elif sect == "firewall service group":
            nm = cur.get("_name")
            if nm and k == "member":
                svc_groups[nm] = vals

    out: list[dict[str, Any]] = []
    for r in raw_rules:
        res_svc = _resolve_tokens(r["svc"], svcs, svc_groups)
        out.append({
            "idx": len(out),
            "position": len(out) + 1,
            "name": r["name"],
            "vendor": "fortigate",
            "from_zones": r["from"],
            "to_zones": r["to"],
            "src": _resolve_tokens(r["src"], addrs, groups),
            "dst": _resolve_tokens(r["dst"], addrs, groups),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, svcs),
            "action": _norm_action(r["action"]),
            "enabled": bool(r["enabled"]),
            "logging": bool(r["logging"]),
            "description": r["description"],
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def _junos_statements(text: str) -> list[str]:
    """Flatten display-set or curly-brace Junos config into statement lines."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if any(ln.startswith(("set ", "deactivate ")) for ln in lines):
        out: list[str] = []
        for ln in lines:
            if ln.startswith("set "):
                out.append(ln[4:].strip())
            elif ln.startswith("deactivate "):
                out.append(ln)
        return out
    # Curly-brace parser
    out = []
    stack: list[str] = []
    for ln in lines:
        ln = re.sub(r"\s*#.*$", "", ln).strip()
        if not ln:
            continue
        if ln.endswith("{"):
            head = ln[:-1].strip()
            if head.startswith("inactive:"):
                head = head[9:].strip()
                out.append("deactivate " + " ".join(stack + [head]))
            stack.append(head)
        elif ln == "}":
            if stack:
                stack.pop()
        elif ln.endswith(";"):
            body = ln[:-1].strip()
            inactive = False
            if body.startswith("inactive:"):
                inactive = True
                body = body[9:].strip()
            stmt = " ".join(stack + [body])
            out.append(("deactivate " if inactive else "") + stmt)
    return out


def _junos_tokens(st: str) -> list[str]:
    try:
        return shlex.split(st)
    except ValueError:
        return st.split()


def parse_junos(text: str) -> list[dict[str, Any]]:
    stmts = _junos_statements(text)
    rules: dict[tuple[tuple[str, str], str], dict[str, Any]] = {}
    order: list[tuple[tuple[str, str], str]] = []
    addrs: dict[str, list[str]] = {}
    groups: dict[str, list[str]] = {}
    apps: dict[str, dict[str, str]] = {}
    deactivated: set[str] = set()

    for st in stmts:
        if st.startswith("deactivate "):
            m = re.match(r"^deactivate security policies (?:from-zone (\S+) to-zone (\S+)|global) policy (\S+)", st)
            if m:
                deactivated.add(f"{m.group(1) or 'global'}>{m.group(2) or 'global'}:{m.group(3)}")
            continue
        t = _junos_tokens(st)
        if len(t) > 4 and t[0] == "applications" and t[1] == "application":
            a = apps.setdefault(t[2], {"proto": "tcp", "dport": ""})
            if t[3] == "protocol":
                a["proto"] = t[4]
            elif t[3] == "destination-port":
                a["dport"] = t[4]
            continue
        if t[:2] == ["security", "address-book"] and len(t) >= 5:
            rest = t[3:]
            if rest[0] == "address" and len(rest) >= 3:
                addrs[rest[1]] = [rest[2]]
            elif rest[0] == "address-set" and len(rest) >= 4 and rest[2] in ("address", "address-set"):
                groups.setdefault(rest[1], []).append(rest[3])
            continue
        if t[:3] == ["security", "zones", "security-zone"] and len(t) >= 7 and t[4] == "address-book":
            if t[5] == "address" and len(t) >= 8:
                addrs[t[6]] = [t[7]]
            elif t[5] == "address-set" and len(t) >= 9 and t[7] in ("address", "address-set"):
                groups.setdefault(t[6], []).append(t[8])
            continue
        if t[:2] == ["security", "policies"]:
            p = t[2:]
            if p[:2] == ["global", "policy"] and len(p) >= 3:
                pair, nm, rest = ("global", "global"), p[2], p[3:]
            elif len(p) >= 6 and p[0] == "from-zone" and p[2] == "to-zone" and p[4] == "policy":
                pair, nm, rest = (p[1], p[3]), p[5], p[6:]
            else:
                continue
            key = (pair, nm)
            if key not in rules:
                rid = f"{pair[0]}>{pair[1]}:{nm}"
                rules[key] = {
                    "id": rid,
                    "name": f"{nm} ({pair[0]} to {pair[1]})" if pair[0] != "global" else f"{nm} (global)",
                    "from": [pair[0]], "to": [pair[1]], "src": [], "dst": [], "svc": [],
                    "action": "deny", "enabled": True, "logging": False, "description": "",
                }
                order.append(key)
            r = rules[key]
            if rest[:2] == ["match", "source-address"] and len(rest) > 2:
                r["src"].extend(x for x in rest[2:] if x not in ("[", "]"))
            elif rest[:2] == ["match", "destination-address"] and len(rest) > 2:
                r["dst"].extend(x for x in rest[2:] if x not in ("[", "]"))
            elif rest[:2] == ["match", "application"] and len(rest) > 2:
                r["svc"].extend(x for x in rest[2:] if x not in ("[", "]"))
            elif rest[:1] == ["then"] and len(rest) > 1:
                if rest[1] in ("permit", "deny", "reject"):
                    r["action"] = "allow" if rest[1] == "permit" else "deny"
                elif rest[1] == "log":
                    r["logging"] = True
            elif rest[:1] == ["description"] and len(rest) > 1:
                r["description"] = " ".join(rest[1:]).strip('"')

    svcs: dict[str, list[str]] = {}
    for aname, ainfo in apps.items():
        if ainfo["dport"]:
            svcs[aname] = [f"{ainfo['proto']}/{ainfo['dport']}"]

    out: list[dict[str, Any]] = []
    for key in order:
        r = rules[key]
        if r["id"] in deactivated:
            r["enabled"] = False
        res_svc = _resolve_tokens(r["svc"] or ["any"], svcs, {})
        out.append({
            "idx": len(out),
            "position": len(out) + 1,
            "name": r["name"],
            "vendor": "junos",
            "from_zones": r["from"],
            "to_zones": r["to"],
            "src": _resolve_tokens(r["src"] or ["any"], addrs, groups),
            "dst": _resolve_tokens(r["dst"] or ["any"], addrs, groups),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, svcs),
            "action": _norm_action(r["action"]),
            "enabled": bool(r["enabled"]),
            "logging": bool(r["logging"]),
            "description": r["description"],
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def parse_pfsense_xml(text: str) -> list[dict[str, Any]]:
    root = _safe_parse_xml(text)
    if root is None:
        return []
    addrs: dict[str, list[str]] = {}
    svcs: dict[str, list[str]] = {}
    aliases = root.find("aliases")
    if aliases is not None:
        for al in aliases.findall("alias"):
            nm = (al.findtext("name") or "").strip()
            tp = (al.findtext("type") or "").strip().lower()
            raw_addr = (al.findtext("address") or "").strip()
            if not (nm and raw_addr):
                continue
            parts = [x for x in raw_addr.split() if x]
            if tp == "port":
                svcs[nm] = parts
            else:
                addrs[nm] = parts

    filt = root.find("filter")
    if filt is None:
        return []

    out: list[dict[str, Any]] = []
    for idx, r in enumerate(filt.findall("rule")):
        iface = (r.findtext("interface") or "wan").strip()
        if r.find("floating") is not None:
            iface = f"floating:{iface}"
        descr = (r.findtext("descr") or "").strip()
        tracker = (r.findtext("tracker") or str(idx + 1)).strip()
        name = descr or f"{iface}-rule-{tracker}"
        action = _norm_action(r.findtext("type") or "pass")
        enabled = r.find("disabled") is None
        logging_on = r.find("log") is not None
        proto = (r.findtext("protocol") or "any").strip().lower()

        src_el = r.find("source")
        if src_el is None or src_el.find("any") is not None:
            src_raw = ["any"]
        else:
            sval = (src_el.findtext("address") or src_el.findtext("network") or "any").strip()
            src_raw = [sval]

        dst_el = r.find("destination")
        dport = ""
        if dst_el is None or dst_el.find("any") is not None:
            dst_raw = ["any"]
            if dst_el is not None:
                dport = (dst_el.findtext("port") or "").strip()
        else:
            dval = (dst_el.findtext("address") or dst_el.findtext("network") or "any").strip()
            dst_raw = [dval]
            dport = (dst_el.findtext("port") or "").strip()

        if dport:
            if dport in svcs:
                svc_raw = [f"{proto}/{p}" if proto in ("tcp", "udp") else p for p in svcs[dport]]
            elif proto in ("tcp", "udp"):
                svc_raw = [f"{proto}/{dport}"]
            else:
                svc_raw = [dport]
        elif proto in ("icmp", "icmpv6"):
            svc_raw = ["icmp"]
        else:
            svc_raw = ["any"]

        res_svc = _resolve_tokens(svc_raw, svcs, {})
        out.append({
            "idx": len(out),
            "position": len(out) + 1,
            "name": name,
            "vendor": "pfsense",
            "from_zones": [iface],
            "to_zones": ["any"],
            "src": _resolve_tokens(src_raw, addrs, {}),
            "dst": _resolve_tokens(dst_raw, addrs, {}),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, svcs),
            "action": action,
            "enabled": enabled,
            "logging": logging_on,
            "description": descr,
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def _ftd_extract_names(val: Any) -> list[str]:
    if not val:
        return ["any"]
    if isinstance(val, str):
        return [val.strip()] if val.strip() else ["any"]
    if isinstance(val, dict):
        items = list(val.get("objects") or []) + list(val.get("literals") or [])
        out: list[str] = []
        for it in items:
            if isinstance(it, dict):
                v = it.get("value") or it.get("port") or it.get("name")
                if v is not None:
                    proto = str(it.get("protocol") or "").lower()
                    if proto in ("6", "tcp") and str(v).isdigit():
                        out.append(f"tcp/{v}")
                    elif proto in ("17", "udp") and str(v).isdigit():
                        out.append(f"udp/{v}")
                    else:
                        out.append(str(v).strip())
            elif isinstance(it, str) and it.strip():
                out.append(it.strip())
        return out or ["any"]
    if isinstance(val, list):
        out = []
        for it in val:
            if isinstance(it, dict):
                v = it.get("value") or it.get("port") or it.get("name")
                if v is not None:
                    out.append(str(v).strip())
            elif isinstance(it, str) and it.strip():
                out.append(it.strip())
        return out or ["any"]
    return ["any"]


def parse_ftd_json(text: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        raw_rules = data.get("access_rules") or data.get("rules") or data.get("items") or []
        net_objs = {str(k): ([v] if isinstance(v, str) else list(v)) for k, v in (data.get("networkObjects") or {}).items()}
        port_objs = {str(k): ([v] if isinstance(v, str) else list(v)) for k, v in (data.get("portObjects") or {}).items()}
    elif isinstance(data, list):
        raw_rules = data
        net_objs, port_objs = {}, {}
    else:
        return []

    out: list[dict[str, Any]] = []
    for idx, r in enumerate(raw_rules):
        if not isinstance(r, dict):
            continue
        name = str(r.get("name") or r.get("id") or f"ftd-rule-{idx + 1}").strip()
        from_z = _ftd_extract_names(r.get("sourceZones") or r.get("source_zones"))
        to_z = _ftd_extract_names(r.get("destinationZones") or r.get("destination_zones"))
        src_raw = _ftd_extract_names(r.get("sourceNetworks") or r.get("source_networks") or r.get("source"))
        dst_raw = _ftd_extract_names(r.get("destinationNetworks") or r.get("destination_networks") or r.get("destination"))
        svc_raw = _ftd_extract_names(r.get("destinationPorts") or r.get("destination_ports") or r.get("services") or r.get("ports"))
        action = _norm_action(r.get("action") or "ALLOW")
        enabled = bool(r.get("enabled", True))
        ev_log = str(r.get("eventLogAction") or r.get("event_log_action") or "").upper()
        logging_on = bool(
            r.get("logBegin")
            or r.get("logEnd")
            or r.get("sendEventsToFMC")
            or r.get("enableSyslog")
            or ("LOG" in ev_log and "NONE" not in ev_log)
        )
        desc = str(r.get("comment") or r.get("description") or r.get("comments") or "").strip()
        if not desc and isinstance(r.get("commentHistoryList"), list) and r["commentHistoryList"]:
            first_c = r["commentHistoryList"][0]
            if isinstance(first_c, dict):
                desc = str(first_c.get("comment") or "").strip()
        hit_count = r.get("hitCount") if r.get("hitCount") is not None else r.get("hits")
        if hit_count is not None:
            try:
                hit_count = int(hit_count)
            except (ValueError, TypeError):
                hit_count = None
        last_hit_days = r.get("lastHitDays") if r.get("lastHitDays") is not None else r.get("last_hit_days")
        if last_hit_days is not None:
            try:
                last_hit_days = int(last_hit_days)
            except (ValueError, TypeError):
                last_hit_days = None

        res_svc = _resolve_tokens(svc_raw, port_objs, {})
        out.append({
            "idx": len(out),
            "position": len(out) + 1,
            "name": name,
            "vendor": "ftd",
            "from_zones": from_z,
            "to_zones": to_z,
            "src": _resolve_tokens(src_raw, net_objs, {}),
            "dst": _resolve_tokens(dst_raw, net_objs, {}),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, port_objs),
            "action": action,
            "enabled": enabled,
            "logging": logging_on,
            "description": desc,
            "hit_count": hit_count,
            "last_hit_days": last_hit_days,
        })
    return out




def _iosxe_port_token(proto: str, tok: str) -> str:
    named = {"www": "80", "http": "80", "https": "443", "ssh": "22", "telnet": "23", "rdp": "3389", "domain": "53", "smtp": "25"}
    p = named.get(tok.lower(), tok)
    return f"{proto}/{p}" if p.isdigit() else tok


def parse_iosxe(text: str) -> list[dict[str, Any]]:
    """Parse Cisco IOS-XE extended IP access-lists into normalized rules."""
    out: list[dict[str, Any]] = []
    acl = ""
    pending_remark = ""
    pos = 0
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m_acl = re.match(r"(?i)^ip\s+access-list\s+extended\s+(\S+)", line)
        if m_acl:
            acl = m_acl.group(1)
            pending_remark = ""
            continue
        if not acl:
            continue
        if not raw[0].isspace() and not re.match(r"(?i)^(?:\d+\s+)?(?:permit|deny|remark)\b", line):
            acl = ""
            pending_remark = ""
            continue
        m_rem = re.match(r"(?i)^(?:\d+\s+)?remark\s+(.+)$", line)
        if m_rem:
            pending_remark = m_rem.group(1).strip()
            continue
        m_ace = re.match(r"(?i)^(?:(\d+)\s+)?(permit|deny)\s+(ip|tcp|udp|icmp)\s+(.+)$", line)
        if not m_ace:
            continue
        seq, act_raw, proto, rest = m_ace.group(1), m_ace.group(2).lower(), m_ace.group(3).lower(), m_ace.group(4)
        tokens = rest.split()
        idx = 0
        def _pop_addr() -> str:
            nonlocal idx
            if idx >= len(tokens):
                return "any"
            t = tokens[idx].lower()
            if t == "any":
                idx += 1
                return "any"
            if t == "host" and idx + 1 < len(tokens):
                addr = tokens[idx + 1]
                idx += 2
                return f"{addr}/32"
            if idx + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx]) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx + 1]):
                ip_s, wc_s = tokens[idx], tokens[idx + 1]
                idx += 2
                try:
                    wc_int = int(ipaddress.IPv4Address(wc_s))
                    mask_int = (~wc_int) & 0xFFFFFFFF
                    prefix = bin(mask_int).count("1")
                    return f"{ip_s}/{prefix}"
                except Exception:
                    return ip_s
            val = tokens[idx]
            idx += 1
            return val
        src_tok = _pop_addr()
        dst_tok = _pop_addr()
        svc_raw: list[str] = []
        logging_on = False
        while idx < len(tokens):
            tk = tokens[idx].lower()
            if tk in ("log", "log-input"):
                logging_on = True
                idx += 1
            elif tk == "eq" and idx + 1 < len(tokens):
                svc_raw.append(_iosxe_port_token(proto, tokens[idx + 1]))
                idx += 2
            elif tk == "range" and idx + 2 < len(tokens):
                svc_raw.append(f"{proto}/{tokens[idx + 1]}-{tokens[idx + 2]}")
                idx += 3
            else:
                idx += 1
        if not svc_raw:
            svc_raw = ["any"] if proto == "ip" else [proto]
        pos += 1
        out.append({
            "position": pos,
            "name": f"{acl}:{seq or pos}",
            "from_zones": [acl],
            "to_zones": ["any"],
            "src": _resolve_tokens([src_tok], {}, {}),
            "dst": _resolve_tokens([dst_tok], {}, {}),
            "svc": svc_raw,
            "ranges": _svc_ranges(svc_raw, {}),
            "action": "allow" if act_raw == "permit" else "deny",
            "enabled": True,
            "logging": logging_on,
            "description": pending_remark,
            "hit_count": None,
            "last_hit_days": None,
        })
        pending_remark = ""
    return out


def parse_vyos(text: str) -> list[dict[str, Any]]:
    """Parse VyOS `set firewall ipv4 ... rule <n>` / `set firewall name ... rule <n>` commands."""
    rules_map: dict[tuple[str, int], dict[str, Any]] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(
            r"(?i)^set\s+firewall\s+(?:ipv4\s+(\S+)\s+filter|name\s+(\S+))\s+rule\s+(\d+)\s+(.+)$",
            line,
        )
        if not m:
            continue
        chain = m.group(1) or m.group(2) or "default"
        rnum = int(m.group(3))
        rest = m.group(4).strip()
        r = rules_map.setdefault((chain, rnum), {
            "chain": chain, "num": rnum, "action": "allow", "src": [], "dst": [],
            "proto": "any", "ports": [], "enabled": True, "logging": False, "description": "",
        })
        if rest.startswith("action "):
            act = rest.split(None, 1)[1].strip("'\" ").lower()
            r["action"] = "allow" if act == "accept" else "deny"
        elif rest.startswith("source address "):
            r["src"].append(rest.split(None, 2)[2].strip("'\" "))
        elif rest.startswith("destination address "):
            r["dst"].append(rest.split(None, 2)[2].strip("'\" "))
        elif rest.startswith("destination port "):
            r["ports"].append(rest.split(None, 2)[2].strip("'\" "))
        elif rest.startswith("protocol "):
            r["proto"] = rest.split(None, 1)[1].strip("'\" ").lower()
        elif rest.startswith("log "):
            r["logging"] = rest.split(None, 1)[1].strip("'\" ").lower() in ("enable", "true", "yes")
        elif rest.startswith("description "):
            r["description"] = rest.split(None, 1)[1].strip("'\" ")
        elif rest == "disable":
            r["enabled"] = False
    out: list[dict[str, Any]] = []
    for pos, ((chain, rnum), r) in enumerate(sorted(rules_map.items()), start=1):
        src_raw = r["src"] or ["any"]
        dst_raw = r["dst"] or ["any"]
        if r["ports"]:
            proto = r["proto"] if r["proto"] in ("tcp", "udp") else "tcp"
            svc_raw = [f"{proto}/{p}" for p in r["ports"]]
        else:
            svc_raw = ["any"] if r["proto"] in ("any", "all") else [r["proto"]]
        out.append({
            "position": pos,
            "name": f"{chain}:{rnum}",
            "from_zones": [chain],
            "to_zones": ["any"],
            "src": _resolve_tokens(src_raw, {}, {}),
            "dst": _resolve_tokens(dst_raw, {}, {}),
            "svc": svc_raw,
            "ranges": _svc_ranges(svc_raw, {}),
            "action": r["action"],
            "enabled": r["enabled"],
            "logging": r["logging"],
            "description": r["description"],
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def parse_mikrotik(text: str) -> list[dict[str, Any]]:
    """Parse MikroTik RouterOS `/ip firewall filter add ...` rules."""
    out: list[dict[str, Any]] = []
    in_filter = False
    pos = 0
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("/ip firewall filter"):
            in_filter = True
            if " add " not in line:
                continue
            body = line.split(" add ", 1)[1]
        elif line.startswith("/"):
            in_filter = False
            continue
        elif in_filter and line.startswith("add "):
            body = line[4:]
        else:
            continue
        kv: dict[str, str] = {}
        try:
            parts = shlex.split(body)
        except ValueError:
            parts = body.split()
        for part in parts:
            if "=" in part:
                k, v = part.split("=", 1)
                kv[k.lower()] = v
        chain = kv.get("chain", "forward")
        act_raw = kv.get("action", "accept").lower()
        action = "allow" if act_raw in ("accept", "fasttrack-connection") else "deny"
        src_raw = [kv["src-address"]] if kv.get("src-address") else ["any"]
        dst_raw = [kv["dst-address"]] if kv.get("dst-address") else ["any"]
        proto = kv.get("protocol", "any").lower()
        dport = kv.get("dst-port", "")
        if dport:
            p = proto if proto in ("tcp", "udp") else "tcp"
            svc_raw = [f"{p}/{x.strip()}" for x in dport.split(",") if x.strip()]
        else:
            svc_raw = ["any"] if proto in ("any", "") else [proto]
        pos += 1
        out.append({
            "position": pos,
            "name": f"{chain}:{pos}",
            "from_zones": [chain],
            "to_zones": ["any"],
            "src": _resolve_tokens(src_raw, {}, {}),
            "dst": _resolve_tokens(dst_raw, {}, {}),
            "svc": svc_raw,
            "ranges": _svc_ranges(svc_raw, {}),
            "action": action,
            "enabled": kv.get("disabled", "no").lower() != "yes",
            "logging": kv.get("log", "no").lower() == "yes",
            "description": kv.get("comment", ""),
            "hit_count": None,
            "last_hit_days": None,
        })
    return out


def detect_vendor(text: str, vendor_hint: str = "") -> str:
    hint = (vendor_hint or "").strip().lower()
    if hint in VALID_VENDORS:
        return hint
    if "palo" in hint or hint.startswith("pan"):
        return "panos"
    if "forti" in hint:
        return "fortigate"
    if "juniper" in hint or "junos" in hint or "srx" in hint:
        return "junos"
    if "pfsense" in hint or "netgate" in hint:
        return "pfsense"
    if "ftd" in hint or "firepower" in hint or "fmc" in hint:
        return "ftd"
    if "iosxe" in hint or "ios-xe" in hint or "cisco" in hint or "c8kv" in hint:
        return "iosxe"
    if "mikrotik" in hint or "routeros" in hint or "chr" in hint:
        return "mikrotik"
    if "vyos" in hint:
        return "vyos"

    s = (text or "").lstrip()
    if s.startswith(("{", "[")):
        return "ftd"
    if "<pfsense" in s[:500].lower() or "<filter>" in s[:2000].lower():
        return "pfsense"
    if "<config" in s[:500].lower() or "<rulebase" in s[:4000].lower() or "rulebase security rules" in s:
        return "panos"
    if "config firewall policy" in s:
        return "fortigate"
    if re.search(r"security\s+policies\s+(from-zone|global)|security\s*\{\s*policies", s):
        return "junos"
    if re.search(r"(?im)^ip\s+access-list\s+extended\s+", s):
        return "iosxe"
    if re.search(r"(?im)^set\s+firewall\s+(?:ipv4|name)\s+", s):
        return "vyos"
    if "/ip firewall filter" in s:
        return "mikrotik"
    return ""


def parse_vendor_config(text: str, vendor: str = "") -> tuple[str, list[dict[str, Any]]]:
    v = detect_vendor(text, vendor)
    if v == "panos":
        s = (text or "").lstrip()
        if s.startswith("<") or "<security>" in s or "<rulebase>" in s:
            return "panos", parse_panos_xml(text)
        return "panos", parse_panos_set(text)
    if v == "fortigate":
        return "fortigate", parse_fortigate(text)
    if v == "junos":
        return "junos", parse_junos(text)
    if v == "pfsense":
        return "pfsense", parse_pfsense_xml(text)
    if v == "ftd":
        return "ftd", parse_ftd_json(text)
    if v == "iosxe":
        return "iosxe", parse_iosxe(text)
    if v == "vyos":
        return "vyos", parse_vyos(text)
    if v == "mikrotik":
        return "mikrotik", parse_mikrotik(text)
    return "", []


# ------------------------------------------------------------------ deterministic hygiene analyzer

def _make_finding_id(vendor: str, device_name: str, rule_position: int, rule_name: str, finding_type: str) -> str:
    raw = f"{vendor}|{device_name}|{rule_position}|{rule_name}|{finding_type}".encode("utf-8")
    return "rh-" + hashlib.sha256(raw).hexdigest()[:12]


def analyze_rules(
    rules: list[dict[str, Any]],
    *,
    vendor: str,
    device_name: str = "firewall",
    org_id: int = 1,
    asset_id: int = 0,
    stale_days: int = DEFAULT_STALE_DAYS,
) -> list[dict[str, Any]]:
    """Run deterministic hygiene checks on a normalized rule list for one firewall."""
    v = vendor if vendor in VALID_VENDORS else detect_vendor("", vendor) or "panos"
    v_label = VENDORS.get(v, v)
    findings: list[dict[str, Any]] = []

    def add(rule: dict[str, Any], ftype: str, severity: str, detail: str, related_rule: str = "") -> None:
        fid = _make_finding_id(v, device_name, int(rule["position"]), str(rule["name"]), ftype)
        findings.append({
            "finding_id": fid,
            "org_id": int(org_id),
            "asset_id": int(asset_id),
            "device_name": str(device_name),
            "vendor": v,
            "vendor_label": v_label,
            "rule_name": str(rule["name"]),
            "rule_position": int(rule["position"]),
            "action": str(rule["action"]),
            "enabled": bool(rule["enabled"]),
            "finding_type": ftype,
            "finding_label": FINDING_TYPES[ftype],
            "severity": severity,
            "related_rule": related_rule,
            "detail": detail,
            "remediation": _REMEDIATION[ftype],
        })

    enabled_seen: list[dict[str, Any]] = []

    for r in rules:
        pos = int(r["position"])
        rname = str(r["name"])

        # 1. Disabled / stale rules
        if not r["enabled"]:
            add(
                r,
                "disabled_stale",
                "low",
                f"Rule '{rname}' (#{pos}) is disabled and should be reviewed for removal.",
            )
            continue

        hit_count = r.get("hit_count")
        last_hit_days = r.get("last_hit_days")
        if hit_count is not None and hit_count == 0:
            add(
                r,
                "disabled_stale",
                "medium",
                f"Rule '{rname}' (#{pos}) has 0 recorded hits and appears unused.",
            )
        elif last_hit_days is not None and last_hit_days >= stale_days:
            add(
                r,
                "disabled_stale",
                "medium",
                f"Rule '{rname}' (#{pos}) has not matched traffic in {last_hit_days} days (threshold: {stale_days}d).",
            )

        # 2. Shadowed & redundant rules (against earlier enabled rules)
        for prev in enabled_seen:
            if _rule_covers(prev, r):
                if prev["action"] != r["action"]:
                    add(
                        r,
                        "shadowed",
                        "high",
                        f"Rule '{rname}' (#{pos}, {r['action']}) is shadowed by earlier {prev['action']} rule '{prev['name']}' (#{prev['position']}) and cannot match traffic.",
                        related_rule=str(prev["name"]),
                    )
                else:
                    exact = _rule_covers(r, prev)
                    kind_txt = "duplicates" if exact else "is subsumed by"
                    add(
                        r,
                        "redundant",
                        "medium",
                        f"Rule '{rname}' (#{pos}, {r['action']}) {kind_txt} earlier {prev['action']} rule '{prev['name']}' (#{prev['position']}).",
                        related_rule=str(prev["name"]),
                    )
                break

        # 3. Overly permissive (any -> any) & exposed admin ports (22/23/80/3389)
        if r["action"] == "allow":
            broad_src = _is_any(r["src"])
            broad_dst = _is_any(r["dst"])
            any_svc = r["ranges"] is None
            admin_hits = _matching_admin_ports(r["ranges"])

            if broad_src and broad_dst and any_svc:
                add(
                    r,
                    "overly_permissive",
                    "critical",
                    f"Rule '{rname}' (#{pos}) permits any source to any destination on any port/service.",
                )
            elif broad_src and broad_dst:
                add(
                    r,
                    "overly_permissive",
                    "high",
                    f"Rule '{rname}' (#{pos}) permits any source to any destination.",
                )

            if broad_src and admin_hits:
                port_desc = ", ".join(f"{p}/{lbl}" for p, lbl in admin_hits)
                sev = "critical" if any(p in (22, 23, 3389) for p, _ in admin_hits) else "high"
                add(
                    r,
                    "exposed_admin_port",
                    sev,
                    f"Rule '{rname}' (#{pos}) exposes admin port(s) {port_desc} to any source.",
                )
            elif (not broad_src) and broad_dst and any(p == 23 for p, _ in admin_hits):
                add(
                    r,
                    "exposed_admin_port",
                    "high",
                    f"Rule '{rname}' (#{pos}) permits cleartext Telnet (23/Telnet) to any destination.",
                )

        # 4. Missing logging
        if not r.get("logging", False):
            sev = "medium" if r["action"] == "allow" else "low"
            add(
                r,
                "missing_logging",
                sev,
                f"Rule '{rname}' (#{pos}, {r['action']}) does not have session/traffic logging enabled.",
            )

        # 5. Missing description
        if not str(r.get("description") or "").strip():
            add(
                r,
                "missing_description",
                "low",
                f"Rule '{rname}' (#{pos}) has no description or comment documenting its purpose.",
            )

        enabled_seen.append(r)

    return findings


def analyze_config(
    text: str,
    *,
    vendor: str = "",
    device_name: str = "firewall",
    org_id: int = 1,
    asset_id: int = 0,
    stale_days: int = DEFAULT_STALE_DAYS,
) -> dict[str, Any]:
    """Parse a raw vendor config and return normalized rules + deterministic hygiene findings."""
    v, rules = parse_vendor_config(text, vendor=vendor)
    if not v or not rules:
        return {"vendor": v, "rules": [], "findings": []}
    findings = analyze_rules(
        rules,
        vendor=v,
        device_name=device_name,
        org_id=org_id,
        asset_id=asset_id,
        stale_days=stale_days,
    )
    return {"vendor": v, "rules": rules, "findings": findings}


# ------------------------------------------------------------------ org-scoped DB loader & summary

def _rules_from_fw_analysis(blob_text: str, fmt: str, vendor_hint: str) -> tuple[str, list[dict[str, Any]]]:
    v = detect_vendor("", fmt) or detect_vendor("", vendor_hint) or "panos"
    try:
        blob = json.loads(blob_text or "{}")
    except ValueError:
        return v, []
    raw_rules = blob.get("rules") or []
    addrs = blob.get("addrs") or {}
    groups = blob.get("groups") or {}
    svcs = blob.get("svcs") or {}
    out: list[dict[str, Any]] = []
    for i, r in enumerate(raw_rules):
        svc = list(r.get("svc") or ["any"])
        if v == "panos" and all(str(s).lower() == "application-default" for s in svc):
            svc = list(r.get("app") or ["any"])
        res_svc = _resolve_tokens(svc, svcs, groups)
        hits = r.get("hits") if r.get("hits") is not None else r.get("hit_count")
        if hits is not None:
            try:
                hits = int(hits)
            except (ValueError, TypeError):
                hits = None
        out.append({
            "idx": i,
            "position": i + 1,
            "name": str(r.get("name") or f"rule-{i + 1}"),
            "vendor": v,
            "from_zones": list(r.get("from") or ["any"]),
            "to_zones": list(r.get("to") or ["any"]),
            "src": _resolve_tokens(list(r.get("src") or ["any"]), addrs, groups),
            "dst": _resolve_tokens(list(r.get("dst") or ["any"]), addrs, groups),
            "svc": res_svc,
            "ranges": _svc_ranges(res_svc, svcs),
            "action": _norm_action(r.get("action") or "allow"),
            "enabled": bool(r.get("enabled", True)),
            "logging": bool(r.get("logging", False)),
            "description": str(r.get("description") or r.get("comment") or "").strip(),
            "hit_count": hits,
            "last_hit_days": r.get("last_hit_days"),
        })
    return v, out


def load_org_rule_hygiene(
    org_id: int,
    *,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
    stale_days: int = DEFAULT_STALE_DAYS,
) -> dict[str, Any]:
    """Load and analyze all firewall rulebases belonging to org_id (strictly tenant-isolated)."""
    tables = _tables()
    org_rows = ten.q_raw("SELECT id, name FROM orgs WHERE id=?", (int(org_id),))
    org_row = org_rows[0] if org_rows else None
    org_name = str(org_row["name"]) if org_row else f"Org {org_id}"

    devices: dict[int, dict[str, Any]] = {}
    vendor_hints: dict[int, str] = {}
    if "cfg_targets" in tables:
        for t in ten.q_raw(
            "SELECT t.asset_id, t.vendor FROM cfg_targets t JOIN assets a ON a.id=t.asset_id WHERE a.org_id=?",
            (int(org_id),),
        ):
            vendor_hints[int(t["asset_id"])] = str(t.get("vendor") or "")

    # 1. Prefer raw config backups (cfg_versions) so logging & descriptions are preserved
    if "cfg_versions" in tables and "assets" in tables:
        assets = ten.q_raw(
            "SELECT id, name, vendor FROM assets WHERE org_id=? AND type IN ('Firewall','Router','Network') ORDER BY id",
            (int(org_id),),
        )
        for a in assets:
            aid = int(a["id"])
            cvs = ten.q_raw(
                "SELECT body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1",
                (aid,),
            )
            cv = cvs[0] if cvs else None
            if not cv or not cv.get("body"):
                continue
            hint = vendor_hints.get(aid) or str(a.get("vendor") or "")
            v, rules = parse_vendor_config(str(cv["body"]), vendor=hint)
            if v and rules:
                devices[aid] = {
                    "asset_id": aid,
                    "device_name": str(a["name"] or f"device-{aid}"),
                    "vendor": v,
                    "rules": rules,
                }

    # 2. Junos NETCONF backups
    if "junos_backups" in tables and "assets" in tables:
        from . import junos_netconf as JN
        rows = ten.q_raw(
            "SELECT b.id, b.asset_id, a.name FROM junos_backups b JOIN assets a ON a.id=b.asset_id "
            "WHERE a.org_id=? ORDER BY b.id DESC",
            (int(org_id),),
        )
        for b in rows:
            aid = int(b["asset_id"])
            if aid in devices:
                continue
            try:
                body = JN.backup_body(b["id"], aid) or ""
            except Exception:
                body = ""
            rules = parse_junos(body)
            if rules:
                devices[aid] = {
                    "asset_id": aid,
                    "device_name": str(b["name"] or f"device-{aid}"),
                    "vendor": "junos",
                    "rules": rules,
                }

    # 3. Fallback to fw_analyses for assets without raw config backups
    if "fw_analyses" in tables and "assets" in tables:
        rows = ten.q_raw(
            "SELECT f.asset_id, f.fmt, f.rules, a.name, a.vendor FROM fw_analyses f "
            "JOIN assets a ON a.id=f.asset_id WHERE a.org_id=? ORDER BY f.id DESC",
            (int(org_id),),
        )
        for r in rows:
            aid = int(r["asset_id"])
            if aid in devices:
                continue
            v, rules = _rules_from_fw_analysis(str(r.get("rules") or ""), str(r.get("fmt") or ""), str(r.get("vendor") or ""))
            if rules:
                devices[aid] = {
                    "asset_id": aid,
                    "device_name": str(r["name"] or f"device-{aid}"),
                    "vendor": v,
                    "rules": rules,
                }

    all_findings: list[dict[str, Any]] = []
    total_rules = 0
    for d in devices.values():
        total_rules += len(d["rules"])
        all_findings.extend(
            analyze_rules(
                d["rules"],
                vendor=d["vendor"],
                device_name=d["device_name"],
                org_id=org_id,
                asset_id=d["asset_id"],
                stale_days=stale_days,
            )
        )

    # Filter
    v_f = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_f = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_f = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_f = q_text.strip().lower()[:120]

    filtered: list[dict[str, Any]] = []
    for f in all_findings:
        if v_f and f["vendor"] != v_f:
            continue
        if t_f and f["finding_type"] != t_f:
            continue
        if s_f and f["severity"] != s_f:
            continue
        if q_f:
            hay = " ".join(
                str(f.get(k) or "") for k in ("device_name", "vendor_label", "rule_name", "finding_label", "related_rule", "detail")
            ).lower()
            if q_f not in hay:
                continue
        filtered.append(f)

    filtered.sort(
        key=lambda x: (
            SEV_RANK.get(x["severity"], 99),
            x["vendor"],
            x["device_name"].lower(),
            int(x["rule_position"]),
            x["finding_type"],
            x["finding_id"],
        )
    )

    by_severity = {s: 0 for s in SEVERITIES}
    by_type = {t: 0 for t in sorted(FINDING_TYPES.keys())}
    by_vendor = {vk: 0 for vk in sorted(VENDORS.keys())}
    for f in filtered:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_type[f["finding_type"]] = by_type.get(f["finding_type"], 0) + 1
        by_vendor[f["vendor"]] = by_vendor.get(f["vendor"], 0) + 1

    summary = {
        "org_id": int(org_id),
        "org_name": org_name,
        "as_of": now(),
        "devices_analyzed": len(devices),
        "rules_analyzed": total_rules,
        "total_findings": len(filtered),
        "by_severity": by_severity,
        "by_type": by_type,
        "by_vendor": by_vendor,
    }
    return {"items": filtered, "summary": summary}


def build_rule_hygiene_csv(
    org_id: int,
    *,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    res = load_org_rule_hygiene(
        org_id,
        vendor=vendor,
        finding_type=finding_type,
        severity=severity,
        q_text=q_text,
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [c[0] for c in COLS_RULE_HYGIENE]
    w.writerow(cols)
    for row in res["items"]:
        w.writerow([_csv_safe(row.get(c, "")) for c in cols])
    return buf.getvalue()


def build_rule_hygiene_json(
    org_id: int,
    *,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    res = load_org_rule_hygiene(
        org_id,
        vendor=vendor,
        finding_type=finding_type,
        severity=severity,
        q_text=q_text,
    )
    payload = {
        "summary": res["summary"],
        "items": res["items"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


# ------------------------------------------------------------------ UI routes (/network/rule-hygiene)

def _active_org(u: dict[str, Any]) -> int:
    require(u, *READ_ROLES)
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted({int(o) for o in (ten.view_orgs(u) or ())})
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


@router.get("/network/rule-hygiene", response_class=HTMLResponse)
def ui_rule_hygiene(
    request: Request,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u)
    v_clean = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_clean = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = q.strip()[:120]

    data = load_org_rule_hygiene(
        org_id,
        vendor=v_clean,
        finding_type=t_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "rule_hygiene.html",
        u,
        items=data["items"],
        summary=data["summary"],
        nist_scorecard=compute_nist_800_41_scorecard(data, org_id=org_id),
        filter_vendor=v_clean,
        filter_finding_type=t_clean,
        filter_severity=s_clean,
        filter_q=q_clean,
    )


@router.get("/network/rule-hygiene/export.csv")
def ui_rule_hygiene_export_csv(
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u)
    v_clean = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_clean = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = q.strip()[:120]
    data = build_rule_hygiene_csv(
        org_id,
        vendor=v_clean,
        finding_type=t_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported firewall rule hygiene CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-rule-hygiene-org{org_id}.csv"'},
    )


@router.get("/network/rule-hygiene/export.json")
def ui_rule_hygiene_export_json(
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u)
    v_clean = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_clean = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = q.strip()[:120]
    data = build_rule_hygiene_json(
        org_id,
        vendor=v_clean,
        finding_type=t_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported firewall rule hygiene JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-rule-hygiene-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ REST API (/api/v1/network/rule-hygiene)

@router.get("/api/v1/network/rule-hygiene")
def api_network_rule_hygiene(
    request: Request,
    vendor: Optional[str] = None,
    finding_type: Optional[str] = None,
    severity: Optional[str] = None,
    org_id: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    v_clean = (vendor or "").strip().lower()
    if v_clean and v_clean not in VALID_VENDORS:
        raise ApiError(400, "invalid_parameter", "vendor must be 'panos', 'fortigate', 'junos', 'pfsense', or 'ftd'")
    t_clean = (finding_type or "").strip().lower()
    if t_clean and t_clean not in VALID_FINDING_TYPES:
        raise ApiError(
            400,
            "invalid_parameter",
            "finding_type must be 'shadowed', 'redundant', 'disabled_stale', 'overly_permissive', 'exposed_admin_port', 'missing_logging', or 'missing_description'",
        )
    s_clean = (severity or "").strip().lower()
    if s_clean and s_clean not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", "severity must be 'critical', 'high', 'medium', or 'low'")
    q_clean = (q or "").strip()[:120]

    res = load_org_rule_hygiene(
        target_org,
        vendor=v_clean,
        finding_type=t_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "rule_hygiene", res["items"], COLS_RULE_HYGIENE, KEEP_RULE_HYGIENE)
    payload = json.loads(resp.body)
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


# ------------------------------------------------------------------ NIST SP 800-41 Rev 1 Scorecard & Evidence Export

COLS_NIST_800_41 = (
    ("framework", "Compliance standard name (NIST SP 800-41 Rev 1)"),
    ("org_id", "Organization ID evaluated", "int"),
    ("overall_score", "Fleet-wide NIST SP 800-41 compliance score (0-100)", "int"),
    ("overall_grade", "Fleet-wide letter grade (A-F)"),
    ("nist_800_41_ready", "Whether the firewall fleet meets NIST SP 800-41 baseline readiness", "bool"),
    ("devices_evaluated", "Total firewall devices evaluated across adapters", "int"),
    ("rules_evaluated", "Total firewall rules evaluated", "int"),
    ("total_findings", "Total hygiene findings across evaluated rules", "int"),
    ("controls", "Per-section NIST SP 800-41 Rev 1 / SP 800-53 Rev 5 control outcomes", "list"),
    ("devices", "Per-device compliance scores ranked worst-first", "list"),
    ("priority_actions", "Top prioritized remediation actions", "list"),
)

_NIST_800_41_CONTROLS: tuple[tuple[str, str, str, tuple[str, ...], int], ...] = (
    ("4.1", "Default-Deny & Least-Privilege Policy", "SC-7(5), AC-4", ("overly_permissive",), 18),
    ("4.2", "Rule Ordering, Shadowing & Redundancy Hygiene", "CM-6, SC-7", ("shadowed", "redundant"), 8),
    ("4.3", "Administrative & Management Plane Protection", "SC-7(11), AC-17", ("exposed_admin_port",), 20),
    ("4.4", "Policy Logging, Auditing & Accountability", "AU-2, AU-3", ("missing_logging", "missing_description"), 5),
    ("4.5", "Stale & Disabled Policy Lifecycle Cleanup", "CM-7, CM-6", ("disabled_stale",), 6),
)


def _score_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_nist_800_41_scorecard(report: dict[str, Any], *, org_id: int = 1) -> dict[str, Any]:
    """Compute a NIST SP 800-41 Rev 1 Firewall Policy Compliance Scorecard from a rule-hygiene report."""
    items = list(report.get("items") or [])
    summary = dict(report.get("summary") or {})
    by_type: dict[str, int] = {}
    by_device: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in items:
        ft = str(f.get("finding_type") or "")
        by_type[ft] = by_type.get(ft, 0) + 1
        dkey = (str(f.get("device_name") or "unknown"), str(f.get("vendor") or "unknown"))
        by_device.setdefault(dkey, []).append(f)

    controls: list[dict[str, Any]] = []
    total_penalty = 0
    priority_actions: list[str] = []
    for sec, title, sp80053, ftypes, weight in _NIST_800_41_CONTROLS:
        cnt = sum(by_type.get(ft, 0) for ft in ftypes)
        pen = min(weight * 2, cnt * weight) if cnt else 0
        total_penalty += pen
        status = "pass" if cnt == 0 else ("fail" if pen >= 15 else "warn")
        controls.append(
            {
                "section": f"NIST SP 800-41 §{sec}",
                "title": title,
                "nist_800_53": sp80053,
                "finding_types": list(ftypes),
                "finding_count": cnt,
                "status": status,
            }
        )
        if cnt > 0:
            priority_actions.append(
                f"NIST SP 800-41 §{sec} ({sp80053}): remediate {cnt} {', '.join(ftypes)} finding(s) under {title}"
            )

    overall_score = max(0, 100 - min(100, total_penalty))
    overall_grade = _score_grade(overall_score)
    crit_or_high = sum(1 for f in items if str(f.get("severity") or "") in ("critical", "high"))
    ready = overall_score >= 80 and crit_or_high == 0

    devices: list[dict[str, Any]] = []
    for (dname, dvendor), ditems in by_device.items():
        dpen = 0
        for f in ditems:
            sev = str(f.get("severity") or "low")
            dpen += 20 if sev == "critical" else (12 if sev == "high" else (6 if sev == "medium" else 3))
        dscore = max(0, 100 - min(100, dpen))
        devices.append(
            {
                "device_name": dname,
                "vendor": dvendor,
                "finding_count": len(ditems),
                "critical_high_count": sum(1 for f in ditems if str(f.get("severity") or "") in ("critical", "high")),
                "score": dscore,
                "grade": _score_grade(dscore),
            }
        )
    devices.sort(key=lambda x: (x["score"], x["device_name"]))

    return {
        "framework": "NIST SP 800-41 Rev 1 (Guidelines on Firewalls and Firewall Policy)",
        "org_id": int(org_id),
        "overall_score": overall_score,
        "overall_grade": overall_grade,
        "nist_800_41_ready": ready,
        "devices_evaluated": int(summary.get("devices_analyzed") or len(devices)),
        "rules_evaluated": int(summary.get("rules_analyzed") or 0),
        "total_findings": len(items),
        "controls": controls,
        "devices": devices,
        "priority_actions": priority_actions,
    }


def render_nist_800_41_markdown(scorecard: dict[str, Any]) -> str:
    """Render a clean Markdown audit evidence pack for CMMC / FedRAMP / CAB reviewers."""
    lines = [
        f"# {scorecard['framework']} — Firewall Policy Audit Evidence",
        "",
        f"- **Organization ID:** `{scorecard['org_id']}`",
        f"- **Overall Compliance Score:** **{scorecard['overall_score']} / 100 ({scorecard['overall_grade']})**",
        f"- **NIST SP 800-41 Baseline Ready:** `{'YES' if scorecard['nist_800_41_ready'] else 'NO'}`",
        f"- **Scope:** `{scorecard['devices_evaluated']}` firewall device(s), `{scorecard['rules_evaluated']}` rule(s), `{scorecard['total_findings']}` hygiene finding(s)",
        "",
        "## Control Matrix (NIST SP 800-41 Rev 1 / SP 800-53 Rev 5)",
        "",
        "| Section | Control | NIST 800-53 | Findings | Status |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for c in scorecard.get("controls") or []:
        lines.append(
            f"| {c['section']} | {c['title']} | {c['nist_800_53']} | {c['finding_count']} | {str(c['status']).upper()} |"
        )
    if scorecard.get("devices"):
        lines.extend(["", "## Per-Device Scorecard (Worst-First)", "", "| Device | Vendor | Findings | Critical/High | Score | Grade |", "| --- | --- | ---: | ---: | ---: | --- |"])
        for d in scorecard["devices"]:
            lines.append(
                f"| {d['device_name']} | {d['vendor']} | {d['finding_count']} | {d['critical_high_count']} | {d['score']} | {d['grade']} |"
            )
    if scorecard.get("priority_actions"):
        lines.extend(["", "## Priority Remediation Actions", ""])
        for act in scorecard["priority_actions"]:
            lines.append(f"- {act}")
    lines.append("")
    return "\n".join(lines)


@router.get("/network/rule-hygiene/nist-800-41.md")
def ui_rule_hygiene_nist_800_41_md(
    vendor: str = "",
    u=Depends(user),
):
    org_id = _active_org(u)
    v_clean = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    rep = load_org_rule_hygiene(org_id, vendor=v_clean)
    sc = compute_nist_800_41_scorecard(rep, org_id=org_id)
    md = render_nist_800_41_markdown(sc)
    audit(u, f"Exported NIST SP 800-41 firewall policy evidence pack (org {org_id})")
    return Response(
        md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-nist-800-41-org{org_id}.md"'},
    )


@router.get("/api/v1/network/rule-hygiene/nist-800-41")
def api_network_rule_hygiene_nist_800_41(
    request: Request,
    vendor: Optional[str] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)
    v_clean = (vendor or "").strip().lower()
    if v_clean and v_clean not in VALID_VENDORS:
        raise ApiError(400, "invalid_parameter", "Invalid vendor filter")
    rep = load_org_rule_hygiene(target_org, vendor=v_clean)
    return JSONResponse(compute_nist_800_41_scorecard(rep, org_id=target_org))
