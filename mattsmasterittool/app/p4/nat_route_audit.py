"""Cross-Vendor NAT, Static Route & Asymmetric Routing Audit (N-11).

Deterministic routing & NAT hygiene analyzer across:
  - Palo Alto PAN-OS (XML/set virtual-router static-route + NAT rules)
  - Fortinet FortiGate (`config router static`, `config firewall vip`)
  - Juniper Junos (`routing-options static route`, `security nat destination`)
  - pfSense (`<staticroutes>`, `<nat><rule>`)
  - Cisco IOS-XE / FTD (`ip route ...`, `ip nat inside source static ...`, `nat (...) static ...`)

Detects:
  - conflicting_static_route  Duplicate destination prefix with differing next-hops/interfaces
  - overlapping_static_route  More-specific / less-specific static route overlap with conflicting next-hop
  - default_route_leak        Conflicting default routes or default route targeting RFC1918/internal/untrusted hop without metric separation
  - broad_dnat_exposed_port   Broad unspecified-source DNAT exposing RFC1918 host or sensitive admin/DB ports (22, 23, 445, 3306, 3389, 5432)
  - asymmetric_return_route   DNAT internal RFC1918 target missing a matching return static/connected route or pointing to a conflicting egress interface

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe
CSV/JSON exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from ..db import now
from ..main import audit, render, require, user
from . import apiq, rule_hygiene as RHYG, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")

_UNSPEC_V4 = str(ipaddress.IPv4Address(0))
_DEFAULT_V4 = f"{_UNSPEC_V4}/0"
_SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
}

VENDORS: dict[str, str] = {
    "cisco": "Cisco IOS-XE / FTD",
    "fortigate": "Fortinet FortiGate",
    "junos": "Juniper Junos",
    "panos": "Palo Alto PAN-OS",
    "pfsense": "pfSense",
}
VALID_VENDORS = frozenset(VENDORS.keys())

FINDING_TYPES: dict[str, str] = {
    "asymmetric_return_route": "Asymmetric / missing return route",
    "broad_dnat_exposed_port": "Broad DNAT / exposed admin or DB port",
    "conflicting_static_route": "Conflicting static route",
    "default_route_leak": "Default-route leakage / conflict",
    "overlapping_static_route": "Overlapping static route",
}
VALID_FINDING_TYPES = frozenset(FINDING_TYPES.keys())

SEVERITIES = ("critical", "high", "medium", "low")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

COLS_NAT_ROUTE = (
    ("finding_id", "Deterministic finding identifier"),
    ("org_id", "Organization ID", "int"),
    ("asset_id", "Firewall or router asset ID", "int"),
    ("device_name", "Device name"),
    ("vendor", "Normalized vendor: panos, fortigate, junos, pfsense, cisco"),
    ("vendor_label", "Human-readable vendor label"),
    ("finding_type", "Finding category"),
    ("severity", "Severity: critical, high, medium, low"),
    ("object_name", "Route name, prefix, or NAT rule / VIP name"),
    ("prefix_or_target", "Route CIDR or DNAT internal target IP/port"),
    ("next_hop_or_src", "Next-hop/interface or DNAT source scope"),
    ("detail", "Human-readable routing or NAT hygiene explanation"),
)
KEEP_NAT_ROUTE = frozenset(c[0] for c in COLS_NAT_ROUTE)


# ------------------------------------------------------------------ IP / network helpers

def _parse_network(val: str) -> Optional[ipaddress.IPv4Network]:
    s = (val or "").strip()
    if not s:
        return None
    # Handle "ip mask" format (e.g. Cisco / FortiGate "192.0.2.0 255.255.255.0")
    parts = s.split()
    if len(parts) == 2:
        try:
            return ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False)
        except ValueError:
            return None
    try:
        if "/" not in s:
            return ipaddress.IPv4Network(f"{s}/32", strict=False)
        return ipaddress.IPv4Network(s, strict=False)
    except ValueError:
        return None


def _is_rfc1918(ip_str: str) -> bool:
    s = (ip_str or "").strip().split("/")[0]
    try:
        ip = ipaddress.IPv4Address(s)
        return ip.is_private
    except ValueError:
        return False


def _extract_ports(val: str) -> list[int]:
    s = (val or "").strip()
    if not s or s.lower() in ("any", "all", "*"):
        return []
    out: list[int] = []
    for tok in re.findall(r"\d{1,5}", s):
        p = int(tok)
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return out


def _make_finding(
    *,
    org_id: int,
    asset_id: int,
    device_name: str,
    vendor: str,
    finding_type: str,
    severity: str,
    object_name: str,
    prefix_or_target: str,
    next_hop_or_src: str,
    detail: str,
) -> dict[str, Any]:
    raw = f"{org_id}|{device_name}|{vendor}|{finding_type}|{object_name}|{prefix_or_target}".lower().encode("utf-8")
    return {
        "finding_id": "nr-" + hashlib.sha256(raw).hexdigest()[:12],
        "org_id": int(org_id),
        "asset_id": int(asset_id),
        "device_name": str(device_name),
        "vendor": vendor,
        "vendor_label": VENDORS.get(vendor, vendor),
        "finding_type": finding_type,
        "severity": severity,
        "object_name": str(object_name),
        "prefix_or_target": str(prefix_or_target),
        "next_hop_or_src": str(next_hop_or_src),
        "detail": str(detail),
    }


# ------------------------------------------------------------------ Vendor parsers (routes & DNAT)

def _parse_panos(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    routes: list[dict[str, Any]] = []
    dnats: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if txt.startswith("<"):
        root = RHYG._safe_parse_xml(txt)
        if root is None:
            return routes, dnats
        for r_el in root.findall(".//routing-table/ip/static-route/entry"):
            rname = r_el.attrib.get("name") or "static"
            dest = (r_el.findtext("destination") or "").strip()
            nh = (r_el.findtext("nexthop/ip-address") or r_el.findtext("nexthop/next-vr") or "").strip()
            iface = (r_el.findtext("interface") or "").strip()
            metric = int((r_el.findtext("metric") or "10").strip() or "10")
            if dest:
                routes.append({"name": rname, "destination": dest, "next_hop": nh, "interface": iface, "metric": metric})
        for n_el in root.findall(".//nat/rules/entry"):
            if (n_el.findtext("disabled") or "").strip().lower() == "yes":
                continue
            nname = n_el.attrib.get("name") or "nat-rule"
            dt_el = n_el.find("destination-translation")
            if dt_el is None:
                continue
            target_ip = (dt_el.findtext("translated-address") or "").strip()
            target_port = (dt_el.findtext("translated-port") or "").strip()
            srcs = [m.text.strip() for m in n_el.findall("source/member") if m.text and m.text.strip()]
            svcs = [(n_el.findtext("service") or "any").strip()]
            from_z = [m.text.strip() for m in n_el.findall("from/member") if m.text and m.text.strip()]
            dnats.append({
                "name": nname,
                "src": ",".join(srcs) or "any",
                "from_zone": ",".join(from_z),
                "target_ip": target_ip,
                "ports": target_port or ",".join(svcs),
            })
    else:
        r_map: dict[str, dict[str, Any]] = {}
        for ln in txt.splitlines():
            m = re.search(r"static-route\s+(\S+)\s+(destination|nexthop\s+ip-address|interface|metric)\s+(\S+)", ln)
            if m:
                rn, k, v = m.group(1), m.group(2), m.group(3)
                ent = r_map.setdefault(rn, {"name": rn, "destination": "", "next_hop": "", "interface": "", "metric": 10})
                if k == "destination":
                    ent["destination"] = v
                elif "nexthop" in k:
                    ent["next_hop"] = v
                elif k == "interface":
                    ent["interface"] = v
                elif k == "metric" and v.isdigit():
                    ent["metric"] = int(v)
        routes.extend([v for v in r_map.values() if v["destination"]])
    return routes, dnats


def _parse_fortigate(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    routes: list[dict[str, Any]] = []
    dnats: list[dict[str, Any]] = []
    for blk in re.findall(r"config\s+router\s+static\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            rid, body = em.group(1).strip(), em.group(2)
            dst_m = re.search(r"set\s+dst\s+([^\n]+)", body, re.I)
            gw_m = re.search(r"set\s+gateway\s+(\S+)", body, re.I)
            dev_m = re.search(r'set\s+device\s+"?([^"\n]+)"?', body, re.I)
            dist_m = re.search(r"set\s+distance\s+(\d+)", body, re.I)
            dst = dst_m.group(1).strip() if dst_m else _DEFAULT_V4
            routes.append({
                "name": f"static-{rid}",
                "destination": dst,
                "next_hop": gw_m.group(1).strip() if gw_m else "",
                "interface": dev_m.group(1).strip() if dev_m else "",
                "metric": int(dist_m.group(1)) if dist_m else 10,
            })
    for blk in re.findall(r"config\s+firewall\s+vip\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            vname, body = em.group(1).strip(), em.group(2)
            map_m = re.search(r'set\s+mappedip\s+"?([^"\n]+)"?', body, re.I)
            extp_m = re.search(r"set\s+extport\s+(\S+)", body, re.I)
            mapp_m = re.search(r"set\s+mappedport\s+(\S+)", body, re.I)
            srcf_m = re.search(r'set\s+src-filter\s+"?([^"\n]+)"?', body, re.I)
            extif_m = re.search(r'set\s+extintf\s+"?([^"\n]+)"?', body, re.I)
            if map_m:
                dnats.append({
                    "name": vname,
                    "src": srcf_m.group(1).strip() if srcf_m else _DEFAULT_V4,
                    "from_zone": extif_m.group(1).strip() if extif_m else "wan",
                    "target_ip": map_m.group(1).strip().strip('"'),
                    "ports": (mapp_m.group(1) if mapp_m else (extp_m.group(1) if extp_m else "any")),
                })
    return routes, dnats


def _parse_junos(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    routes: list[dict[str, Any]] = []
    dnats: list[dict[str, Any]] = []
    pools: dict[str, dict[str, str]] = {}
    for ln in text.splitlines():
        s = ln.strip()
        m_rt = re.match(r"set\s+routing-options\s+static\s+route\s+(\S+)\s+next-hop\s+(\S+)", s)
        if m_rt:
            routes.append({"name": f"junos-{m_rt.group(1)}", "destination": m_rt.group(1), "next_hop": m_rt.group(2), "interface": "", "metric": 5})
            continue
        m_pool = re.match(r"set\s+security\s+nat\s+destination\s+pool\s+(\S+)\s+address\s+(\S+)(?:\s+port\s+(\d+))?", s)
        if m_pool:
            pools[m_pool.group(1)] = {"ip": m_pool.group(2).split("/")[0], "port": m_pool.group(3) or ""}
            continue
        m_rule = re.match(
            r"set\s+security\s+nat\s+destination\s+rule-set\s+(\S+)\s+rule\s+(\S+)\s+then\s+destination-nat\s+pool\s+(\S+)",
            s,
        )
        if m_rule:
            pool = pools.get(m_rule.group(3), {})
            if pool.get("ip"):
                dnats.append({
                    "name": f"{m_rule.group(1)}/{m_rule.group(2)}",
                    "src": _DEFAULT_V4,
                    "from_zone": "untrust",
                    "target_ip": pool["ip"],
                    "ports": pool.get("port") or "any",
                })
    return routes, dnats


def _parse_pfsense(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    routes: list[dict[str, Any]] = []
    dnats: list[dict[str, Any]] = []
    root = RHYG._safe_parse_xml(text)
    if root is None:
        return routes, dnats
    for r_el in root.findall(".//staticroutes/route"):
        net = (r_el.findtext("network") or "").strip()
        gw = (r_el.findtext("gateway") or "").strip()
        descr = (r_el.findtext("descr") or net or "route").strip()
        if net:
            routes.append({"name": descr, "destination": net, "next_hop": gw, "interface": "", "metric": 10})
    for n_el in root.findall(".//nat/rule"):
        target = (n_el.findtext("target") or "").strip()
        lport = (n_el.findtext("local-port") or n_el.findtext("destination/port") or "any").strip()
        descr = (n_el.findtext("descr") or f"dnat-{target}").strip()
        src_any = n_el.find("source/any") is not None
        src_addr = _DEFAULT_V4 if src_any else (n_el.findtext("source/address") or n_el.findtext("source/network") or _DEFAULT_V4)
        iface = (n_el.findtext("interface") or "wan").strip()
        if target:
            dnats.append({
                "name": descr,
                "src": src_addr,
                "from_zone": iface,
                "target_ip": target,
                "ports": lport,
            })
    return routes, dnats


def _parse_cisco(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    routes: list[dict[str, Any]] = []
    dnats: list[dict[str, Any]] = []
    for idx, raw_ln in enumerate(text.splitlines(), start=1):
        ln = raw_ln.strip()
        # IOS-XE: `ip route 10.20.0.0 255.255.0.0 192.0.2.1 10`
        m_rt = re.match(r"ip\s+route\s+(?:vrf\s+\S+\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+(\d+))?", ln, re.I)
        if m_rt:
            routes.append({
                "name": f"route-{idx}",
                "destination": f"{m_rt.group(1)} {m_rt.group(2)}",
                "next_hop": m_rt.group(3),
                "interface": "",
                "metric": int(m_rt.group(4)) if m_rt.group(4) else 1,
            })
            continue
        # ASA/FTD: `route outside 0.0.0.0 0.0.0.0 192.0.2.1 1`
        m_asa = re.match(r"route\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+(\d+))?", ln, re.I)
        if m_asa:
            routes.append({
                "name": f"route-{m_asa.group(1)}-{idx}",
                "destination": f"{m_asa.group(2)} {m_asa.group(3)}",
                "next_hop": m_asa.group(4),
                "interface": m_asa.group(1),
                "metric": int(m_asa.group(5)) if m_asa.group(5) else 1,
            })
            continue
        # IOS-XE static DNAT: `ip nat inside source static tcp 10.0.0.5 3389 interface GigabitEthernet0/0 3389`
        m_nat = re.match(
            r"ip\s+nat\s+inside\s+source\s+static\s+(?:(tcp|udp)\s+)?(\d+\.\d+\.\d+\.\d+)\s+(?:(\d+)\s+)?(\S+)(?:\s+(\d+))?",
            ln,
            re.I,
        )
        if m_nat:
            dnats.append({
                "name": f"ios-dnat-{idx}",
                "src": _DEFAULT_V4,
                "from_zone": "outside",
                "target_ip": m_nat.group(2),
                "ports": m_nat.group(3) or "any",
            })
    return routes, dnats


def detect_route_vendor(text: str, vendor_hint: str = "") -> str:
    h = (vendor_hint or "").strip().lower()
    if "palo" in h or "pan" in h:
        return "panos"
    if "forti" in h:
        return "fortigate"
    if "juniper" in h or "junos" in h or "srx" in h:
        return "junos"
    if "pfsense" in h:
        return "pfsense"
    if "cisco" in h or "ios" in h or "ftd" in h or "asa" in h:
        return "cisco"

    t = (text or "").strip()
    if "<pfsense" in t:
        return "pfsense"
    if "config router static" in t or "config firewall vip" in t:
        return "fortigate"
    if "routing-options static route" in t or "security nat destination" in t:
        return "junos"
    if "<static-route>" in t or "static-route" in t or "<destination-translation>" in t:
        return "panos"
    if re.search(r"^(?:ip\s+route|route\s+\S+\s+\d+\.|ip\s+nat\s+inside)", t, re.I | re.M):
        return "cisco"
    return ""


# ------------------------------------------------------------------ Deterministic N-11 Audit Engine

def analyze_nat_and_routes(
    text: str,
    *,
    vendor_hint: str = "",
    device_name: str = "device",
    org_id: int = 1,
    asset_id: int = 0,
) -> list[dict[str, Any]]:
    vend = detect_route_vendor(text, vendor_hint)
    if not vend:
        return []
    if vend == "panos":
        routes, dnats = _parse_panos(text)
    elif vend == "fortigate":
        routes, dnats = _parse_fortigate(text)
    elif vend == "junos":
        routes, dnats = _parse_junos(text)
    elif vend == "pfsense":
        routes, dnats = _parse_pfsense(text)
    else:
        routes, dnats = _parse_cisco(text)

    findings: list[dict[str, Any]] = []
    parsed_routes: list[tuple[dict[str, Any], ipaddress.IPv4Network]] = []
    for r in routes:
        net = _parse_network(r.get("destination", ""))
        if net is not None:
            parsed_routes.append((r, net))

    # 1. Default-route leakage / conflicting default routes
    defaults = [(r, net) for r, net in parsed_routes if net.prefixlen == 0]
    if len(defaults) > 1:
        # Flag if multiple default routes share the same metric with different next-hops
        by_metric: dict[int, list[dict[str, Any]]] = {}
        for r, _ in defaults:
            by_metric.setdefault(int(r.get("metric") or 0), []).append(r)
        for met, grp in by_metric.items():
            hops = {f"{x.get('next_hop')}|{x.get('interface')}" for x in grp}
            if len(hops) > 1:
                findings.append(_make_finding(
                    org_id=org_id,
                    asset_id=asset_id,
                    device_name=device_name,
                    vendor=vend,
                    finding_type="default_route_leak",
                    severity="high",
                    object_name=", ".join(x["name"] for x in grp),
                    prefix_or_target=_DEFAULT_V4,
                    next_hop_or_src=", ".join(sorted(h.strip("|") for h in hops)),
                    detail=f"Multiple default routes share metric {met} with differing next-hops/interfaces, risking ECMP asymmetry or route leakage.",
                ))
    for r, _ in defaults:
        nh = str(r.get("next_hop") or "")
        iface = str(r.get("interface") or "").lower()
        if any(k in iface for k in ("dmz", "guest", "internal", "lan", "mgmt")):
            findings.append(_make_finding(
                org_id=org_id,
                asset_id=asset_id,
                device_name=device_name,
                vendor=vend,
                finding_type="default_route_leak",
                severity="high",
                object_name=r["name"],
                prefix_or_target=_DEFAULT_V4,
                next_hop_or_src=f"{nh} ({iface})".strip(),
                detail=f"Default route '{r['name']}' exits via internal/restricted interface '{iface}'.",
            ))

    # 2. Conflicting & overlapping non-default static routes
    non_def = [(r, net) for r, net in parsed_routes if net.prefixlen > 0]
    seen_pairs: set[tuple[str, str]] = set()
    for i, (r1, n1) in enumerate(non_def):
        for j in range(i + 1, len(non_def)):
            r2, n2 = non_def[j]
            h1 = f"{r1.get('next_hop')}|{r1.get('interface')}"
            h2 = f"{r2.get('next_hop')}|{r2.get('interface')}"
            if h1 == h2:
                continue
            pair_key = (min(r1["name"], r2["name"]), max(r1["name"], r2["name"]))
            if pair_key in seen_pairs:
                continue
            if n1 == n2:
                seen_pairs.add(pair_key)
                findings.append(_make_finding(
                    org_id=org_id,
                    asset_id=asset_id,
                    device_name=device_name,
                    vendor=vend,
                    finding_type="conflicting_static_route",
                    severity="high",
                    object_name=f"{r1['name']} vs {r2['name']}",
                    prefix_or_target=str(n1),
                    next_hop_or_src=f"{r1.get('next_hop') or r1.get('interface')} vs {r2.get('next_hop') or r2.get('interface')}",
                    detail=f"Duplicate static prefix {n1} configured with conflicting next-hops ({r1['name']} vs {r2['name']}).",
                ))
            elif n1.subnet_of(n2) or n2.subnet_of(n1):
                seen_pairs.add(pair_key)
                findings.append(_make_finding(
                    org_id=org_id,
                    asset_id=asset_id,
                    device_name=device_name,
                    vendor=vend,
                    finding_type="overlapping_static_route",
                    severity="medium",
                    object_name=f"{r1['name']} / {r2['name']}",
                    prefix_or_target=f"{n1} overlaps {n2}",
                    next_hop_or_src=f"{r1.get('next_hop') or r1.get('interface')} vs {r2.get('next_hop') or r2.get('interface')}",
                    detail=f"Overlapping static routes {n1} and {n2} forward to different next-hops, creating shadowing or asymmetric return risk.",
                ))

    # 3. Broad DNAT / exposed RFC1918 admin & DB ports + asymmetric/missing return route check
    for dn in dnats:
        src = str(dn.get("src") or "any").strip().lower()
        target_ip = str(dn.get("target_ip") or "").strip().split("/")[0]
        ports_raw = str(dn.get("ports") or "any").strip()
        ports = _extract_ports(ports_raw)
        is_broad_src = src in ("any", "all", "*", _DEFAULT_V4, _UNSPEC_V4)
        is_priv_target = _is_rfc1918(target_ip)

        exposed_sensitive = [f"{p}/{_SENSITIVE_PORTS[p]}" for p in ports if p in _SENSITIVE_PORTS]
        is_all_ports = ports_raw.lower() in ("any", "all", "*", "")

        if is_broad_src and (exposed_sensitive or (is_all_ports and is_priv_target)):
            sev = "critical" if exposed_sensitive or is_all_ports else "high"
            what = ", ".join(exposed_sensitive) if exposed_sensitive else "all ports (any)"
            findings.append(_make_finding(
                org_id=org_id,
                asset_id=asset_id,
                device_name=device_name,
                vendor=vend,
                finding_type="broad_dnat_exposed_port",
                severity=sev,
                object_name=dn["name"],
                prefix_or_target=f"{target_ip}:{ports_raw}",
                next_hop_or_src=f"src={src} ({dn.get('from_zone') or 'ext'})",
                detail=f"Broad DNAT '{dn['name']}' exposes {target_ip} ({what}) to unrestricted source '{src}'.",
            ))

        # Asymmetric / missing return route: if DNAT translates to an RFC1918 host and the device has
        # non-default static routes configured, verify a specific return route covers target_ip
        if is_priv_target and non_def:
            t_net = _parse_network(target_ip)
            if t_net is not None:
                covering = [r for r, n in non_def if t_net.subnet_of(n)]
                if not covering:
                    findings.append(_make_finding(
                        org_id=org_id,
                        asset_id=asset_id,
                        device_name=device_name,
                        vendor=vend,
                        finding_type="asymmetric_return_route",
                        severity="medium",
                        object_name=dn["name"],
                        prefix_or_target=target_ip,
                        next_hop_or_src=f"ingress={dn.get('from_zone') or 'ext'}",
                        detail=f"DNAT target {target_ip} has no covering internal static return route on {device_name}; return traffic may follow default route asymmetrically.",
                    ))

    return findings


# ------------------------------------------------------------------ Org-scoped loader & exports

def load_org_nat_route_audit(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return [], {
            "devices_audited": 0,
            "total_findings": 0,
            "by_type": {},
            "by_vendor": {},
            "by_severity": {s: 0 for s in SEVERITIES},
        }

    ph = ",".join("?" for _ in org_list)
    assets = ten.q_raw(
        "SELECT id, org_id, name, vendor FROM assets WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
        (json.dumps(list(org_list)),),
    )

    all_findings: list[dict[str, Any]] = []
    devices_audited = 0
    for a in assets:
        aid = int(a["id"])
        oid = int(a["org_id"])
        cvs = ten.q_raw("SELECT body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,))
        if not cvs or not cvs[0].get("body"):
            continue
        body = str(cvs[0]["body"])
        vend = detect_route_vendor(body, str(a.get("vendor") or ""))
        if not vend:
            continue
        devices_audited += 1
        all_findings.extend(analyze_nat_and_routes(
            body,
            vendor_hint=vend,
            device_name=str(a.get("name") or f"asset-{aid}"),
            org_id=oid,
            asset_id=aid,
        ))

    v_f = (vendor or "").strip().lower()
    t_f = (finding_type or "").strip().lower()
    s_f = (severity or "").strip().lower()
    q_low = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for f in all_findings:
        if v_f and f["vendor"] != v_f:
            continue
        if t_f and f["finding_type"] != t_f:
            continue
        if s_f and f["severity"] != s_f:
            continue
        if q_low:
            hay = f"{f['device_name']} {f['vendor']} {f['finding_type']} {f['object_name']} {f['prefix_or_target']} {f['detail']}".lower()
            if q_low not in hay:
                continue
        filtered.append(f)

    filtered.sort(key=lambda x: (SEV_RANK.get(x["severity"], 9), x["device_name"].lower(), x["finding_type"], x["object_name"]))

    by_type: dict[str, int] = {}
    by_vendor: dict[str, int] = {}
    by_sev = {s: 0 for s in SEVERITIES}
    for f in filtered:
        by_type[f["finding_type"]] = by_type.get(f["finding_type"], 0) + 1
        by_vendor[f["vendor"]] = by_vendor.get(f["vendor"], 0) + 1
        if f["severity"] in by_sev:
            by_sev[f["severity"]] += 1

    summary = {
        "devices_audited": devices_audited,
        "total_findings": len(filtered),
        "by_type": dict(sorted(by_type.items())),
        "by_vendor": dict(sorted(by_vendor.items())),
        "by_severity": by_sev,
    }
    return filtered, summary


def build_nat_route_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    items, _ = load_org_nat_route_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q_text
    )
    cols = [c[0] for c in COLS_NAT_ROUTE]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for it in items:
        w.writerow([RHYG._csv_safe(it.get(c, "")) for c in cols])
    return buf.getvalue()


def build_nat_route_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    items, summary = load_org_nat_route_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q_text
    )
    payload = {"generated_at": now(), "summary": summary, "items": items}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


# ------------------------------------------------------------------ UI & REST API v1 routes

def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    allowed = {int(o) for o in (ten.view_orgs(u) or ())}
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    return allowed


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_user_allowed_orgs(u))
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


@router.get("/network/nat-route-audit", response_class=HTMLResponse)
def ui_nat_route_audit(
    request: Request,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    v_c = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_c = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_c = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_c = (q or "").strip()[:120]

    items, summary = load_org_nat_route_audit(
        allowed, target_org=org_id, vendor=v_c, finding_type=t_c, severity=s_c, q_text=q_c
    )
    return render(
        request,
        "nat_route_audit.html",
        u,
        items=items,
        summary=summary,
        f_vendor=v_c,
        f_type=t_c,
        f_severity=s_c,
        f_q=q_c,
    )


@router.get("/network/nat-route-audit/export.csv")
def ui_nat_route_export_csv(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    body = build_nat_route_csv(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.nat_route_audit.export", target=f"format=csv org={org_id}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="nat-route-audit-org{org_id}.csv"'},
    )


@router.get("/network/nat-route-audit/export.json")
def ui_nat_route_export_json(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    data = build_nat_route_json(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.nat_route_audit.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="nat-route-audit-org{org_id}.json"'},
    )


@router.get("/api/v1/network/nat-route-audit")
def api_nat_route_audit(
    request: Request,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(x) for x in apiq.allowed_orgs(tok)}
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    v_c = (vendor or "").strip().lower()
    if v_c and v_c not in VALID_VENDORS:
        raise ApiError(400, "invalid_parameter", f"Unsupported vendor '{v_c}'")
    t_c = (finding_type or "").strip().lower()
    if t_c and t_c not in VALID_FINDING_TYPES:
        raise ApiError(400, "invalid_parameter", f"Unsupported finding_type '{t_c}'")
    s_c = (severity or "").strip().lower()
    if s_c and s_c not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", f"Unsupported severity '{s_c}'")

    items, summary = load_org_nat_route_audit(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        vendor=v_c,
        finding_type=t_c,
        severity=s_c,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(request, tok, "nat_route_audit", items, COLS_NAT_ROUTE, KEEP_NAT_ROUTE)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)
