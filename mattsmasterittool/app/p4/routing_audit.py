"""Routing-Protocol & Control-Plane Hardening Auditor (N-13, NIST SC-5 / SC-7).

Deterministic auditor across:
  - Cisco IOS-XE (`router bgp`, `router ospf`, `control-plane`, `ip verify unicast source reachable-via`)
  - Juniper Junos (`protocols bgp`, `protocols ospf`, `interfaces lo0`, `rpf-check`)
  - Palo Alto PAN-OS (`<protocol><bgp>`, `<protocol><ospf>`, `<zone-protection-profile>`)
  - Fortinet FortiGate (`config router bgp`, `config router ospf`, `config firewall DoS-policy`, `strict-src-check`)
  - VyOS (`protocols bgp`, `protocols ospf`, `firewall` / `rp-filter`)
  - MikroTik RouterOS (`/routing bgp`, `/routing ospf`, `/ip settings rp-filter`, `/ip firewall filter input`)

Detects:
  - bgp_missing_ttl_security           Missing BGP TTL security (GTSM) on eBGP/peer sessions
  - bgp_missing_max_prefix             Missing BGP `maximum-prefix` limit on neighbor/peer group
  - bgp_missing_prefix_or_rpki_filter  Missing BGP inbound/outbound prefix-list, route-map, or RPKI validation
  - bgp_missing_peer_auth              Missing BGP peer authentication (MD5/TCP-AO/password)
  - ospf_missing_passive_or_auth       Missing OSPF `passive-interface default` or area/interface authentication
  - missing_copp                       Missing Control Plane Policing (CoPP / lo0 filter / DoS protection)
  - missing_edge_urpf                  Missing edge uRPF / strict reverse-path filtering

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe
CSV/JSON exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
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

VENDORS: dict[str, str] = {
    "cisco": "Cisco IOS-XE",
    "fortigate": "Fortinet FortiGate",
    "junos": "Juniper Junos",
    "mikrotik": "MikroTik RouterOS",
    "panos": "Palo Alto PAN-OS",
    "vyos": "VyOS",
}
VALID_VENDORS = frozenset(VENDORS.keys())

FINDING_TYPES: dict[str, str] = {
    "bgp_missing_max_prefix": "BGP missing maximum-prefix limit",
    "bgp_missing_peer_auth": "BGP missing peer authentication",
    "bgp_missing_prefix_or_rpki_filter": "BGP missing prefix-list / RPKI filter",
    "bgp_missing_ttl_security": "BGP missing TTL security (GTSM)",
    "missing_copp": "Missing Control Plane Policing (CoPP)",
    "missing_edge_urpf": "Missing edge uRPF / reverse-path filter",
    "ospf_missing_passive_or_auth": "OSPF missing passive-interface default or auth",
}
VALID_FINDING_TYPES = frozenset(FINDING_TYPES.keys())

SEVERITIES = ("critical", "high", "medium", "low")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

COLS_ROUTING_AUDIT = (
    ("finding_id", "Deterministic finding identifier"),
    ("org_id", "Organization ID", "int"),
    ("asset_id", "Router or firewall asset ID", "int"),
    ("device_name", "Device name"),
    ("vendor", "Normalized vendor: cisco, junos, panos, fortigate, vyos, mikrotik"),
    ("vendor_label", "Human-readable vendor label"),
    ("protocol", "Subsystem: bgp, ospf, control_plane, urpf"),
    ("finding_type", "Finding category"),
    ("nist_control", "Primary NIST 800-53 control mapping (SC-5 or SC-7)"),
    ("severity", "Severity: critical, high, medium, low"),
    ("object_name", "Neighbor, area, peer group, or device control plane"),
    ("detail", "Human-readable routing & control-plane hardening explanation"),
)
KEEP_ROUTING_AUDIT = frozenset(c[0] for c in COLS_ROUTING_AUDIT)


def _make_finding(
    *,
    org_id: int,
    asset_id: int,
    device_name: str,
    vendor: str,
    protocol: str,
    finding_type: str,
    nist_control: str,
    severity: str,
    object_name: str,
    detail: str,
) -> dict[str, Any]:
    raw = f"{org_id}|{device_name}|{vendor}|{protocol}|{finding_type}|{object_name}".lower().encode("utf-8")
    return {
        "finding_id": "rt-" + hashlib.sha256(raw).hexdigest()[:12],
        "org_id": int(org_id),
        "asset_id": int(asset_id),
        "device_name": str(device_name),
        "vendor": vendor,
        "vendor_label": VENDORS.get(vendor, vendor),
        "protocol": protocol,
        "finding_type": finding_type,
        "nist_control": nist_control,
        "severity": severity,
        "object_name": str(object_name),
        "detail": str(detail),
    }


def _emit_bgp_checks(
    out: list[dict[str, Any]],
    *,
    org_id: int,
    asset_id: int,
    device_name: str,
    vendor: str,
    peer_name: str,
    has_ttl: bool,
    has_max_pfx: bool,
    has_filter: bool,
    has_auth: bool,
) -> None:
    if not has_ttl:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="bgp",
            finding_type="bgp_missing_ttl_security", nist_control="SC-5", severity="medium",
            object_name=peer_name,
            detail=f"BGP peer '{peer_name}' on {device_name} lacks TTL security (GTSM) protection against off-path session spoofing.",
        ))
    if not has_max_pfx:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="bgp",
            finding_type="bgp_missing_max_prefix", nist_control="SC-5", severity="high",
            object_name=peer_name,
            detail=f"BGP peer '{peer_name}' on {device_name} has no maximum-prefix limit, risking RIB/FIB exhaustion on route leaks.",
        ))
    if not has_filter:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="bgp",
            finding_type="bgp_missing_prefix_or_rpki_filter", nist_control="SC-7", severity="high",
            object_name=peer_name,
            detail=f"BGP peer '{peer_name}' on {device_name} lacks inbound/outbound prefix-list, route-map, or RPKI origin validation.",
        ))
    if not has_auth:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="bgp",
            finding_type="bgp_missing_peer_auth", nist_control="SC-7", severity="high",
            object_name=peer_name,
            detail=f"BGP peer '{peer_name}' on {device_name} has no peer authentication (MD5/TCP-AO/password) configured.",
        ))


def _emit_plane_checks(
    out: list[dict[str, Any]],
    *,
    org_id: int,
    asset_id: int,
    device_name: str,
    vendor: str,
    has_copp: bool,
    has_urpf: bool,
) -> None:
    if not has_copp:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="control_plane",
            finding_type="missing_copp", nist_control="SC-5", severity="high",
            object_name="control-plane",
            detail=f"{VENDORS.get(vendor, vendor)} device {device_name} lacks Control Plane Policing (CoPP) / loopback protect filter.",
        ))
    if not has_urpf:
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor=vendor, protocol="urpf",
            finding_type="missing_edge_urpf", nist_control="SC-7", severity="medium",
            object_name="edge-urpf",
            detail=f"{VENDORS.get(vendor, vendor)} device {device_name} lacks edge uRPF / strict reverse-path filtering.",
        ))


# ------------------------------------------------------------------ Vendor analyzers

def _audit_cisco(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # BGP
    for m in re.finditer(r"router\s+bgp\s+\d+([\s\S]*?)(?=^!|\Z)", text, re.I | re.M):
        blk = m.group(1)
        peers = sorted(set(re.findall(r"neighbor\s+(\S+)\s+remote-as\s+\d+", blk, re.I)))
        has_rpki = bool(re.search(r"bgp\s+rpki\s+server", blk, re.I))
        for p in peers:
            p_esc = re.escape(p)
            p_lines = "\n".join(re.findall(rf"neighbor\s+{p_esc}\s+[^\n]+", blk, re.I))
            _emit_bgp_checks(
                out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", peer_name=p,
                has_ttl=bool(re.search(r"ttl-security\s+hops", p_lines, re.I)),
                has_max_pfx=bool(re.search(r"maximum-prefix\s+\d+", p_lines, re.I)),
                has_filter=has_rpki or bool(re.search(r"(?:prefix-list|route-map|filter-list)\s+\S+", p_lines, re.I)),
                has_auth=bool(re.search(r"(?:password|ao)\s+\S+", p_lines, re.I)),
            )
    # OSPF
    for m in re.finditer(r"router\s+ospf\s+(\d+)([\s\S]*?)(?=^!|\Z)", text, re.I | re.M):
        pid, blk = m.group(1), m.group(2)
        has_passive = bool(re.search(r"passive-interface\s+default", blk, re.I))
        has_auth = bool(re.search(r"area\s+\S+\s+authentication", blk, re.I)) or bool(
            re.search(r"ip\s+ospf\s+authentication", text, re.I)
        )
        if not has_passive or not has_auth:
            missing = []
            if not has_passive:
                missing.append("passive-interface default")
            if not has_auth:
                missing.append("area/interface authentication")
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name=f"ospf-{pid}",
                detail=f"Cisco OSPF process {pid} is missing {', '.join(missing)}.",
            ))

    has_copp = bool(re.search(r"control-plane[\s\S]{0,200}service-policy\s+input", text, re.I))
    has_urpf = bool(re.search(r"ip\s+verify\s+unicast\s+source\s+reachable-via", text, re.I))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", has_copp=has_copp, has_urpf=has_urpf)
    return out


def _audit_junos(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    bgp_groups: dict[str, list[str]] = {}
    ospf_lines: list[str] = []
    for raw in text.splitlines():
        ln = raw.strip()
        m = re.match(r"set\s+protocols\s+bgp\s+group\s+(\S+)\s+(.+)", ln)
        if m:
            bgp_groups.setdefault(m.group(1), []).append(m.group(2))
        if re.match(r"set\s+protocols\s+ospf\b", ln):
            ospf_lines.append(ln)
    has_rpki = "routing-options validation group" in text.lower()
    for grp, lines in bgp_groups.items():
        joined = " ".join(lines).lower()
        _emit_bgp_checks(
            out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", peer_name=grp,
            has_ttl=("ttl " in joined or "multihop ttl" in joined or "gtsm" in joined),
            has_max_pfx=("prefix-limit maximum" in joined),
            has_filter=has_rpki or ("import " in joined or "export " in joined),
            has_auth=("authentication-key" in joined or "authentication-algorithm" in joined),
        )
    if ospf_lines:
        oj = " ".join(ospf_lines).lower()
        has_passive = "passive" in oj
        has_auth = "authentication" in oj
        if not has_passive or not has_auth:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name="ospf",
                detail=f"Junos OSPF on {device_name} is missing passive interface default or area/interface authentication.",
            ))
    has_copp = bool(re.search(r"interfaces\s+lo0\s+unit\s+\d+\s+family\s+inet\s+filter\s+input", text, re.I))
    has_urpf = bool(re.search(r"family\s+inet\s+rpf-check", text, re.I))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", has_copp=has_copp, has_urpf=has_urpf)
    return out


def _audit_panos(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root = RHYG._safe_parse_xml(text)
    if root is None:
        return out
    for pg in root.findall(".//protocol/bgp/peer-group/entry"):
        pname = pg.attrib.get("name") or "bgp-group"
        has_ttl = pg.find(".//ebgp/multihop") is not None or pg.find(".//ttl") is not None
        has_max = pg.find(".//max-prefixes") is not None
        has_filter = root.find(".//protocol/bgp/policy/import/rules/entry") is not None or root.find(".//protocol/bgp/policy/export/rules/entry") is not None
        has_auth = pg.find(".//auth-profile") is not None
        _emit_bgp_checks(
            out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", peer_name=pname,
            has_ttl=has_ttl, has_max_pfx=has_max, has_filter=has_filter, has_auth=has_auth,
        )
    ospf = root.find(".//protocol/ospf")
    if ospf is not None and (ospf.findtext("enable") or "yes").strip().lower() != "no":
        has_passive = any((el.text or "").strip().lower() == "yes" for el in ospf.findall(".//passive"))
        has_auth = ospf.find(".//auth-profile") is not None
        if not has_passive or not has_auth:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name="panos-ospf",
                detail=f"PAN-OS OSPF on {device_name} is missing passive interface controls or auth-profile.",
            ))
    has_copp = root.find(".//zone-protection-profile/entry") is not None or root.find(".//dos-protection-profile/entry") is not None
    has_urpf = any((el.text or "").strip().lower() == "yes" for el in root.findall(".//discard-spoofed-ip-address"))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", has_copp=has_copp, has_urpf=has_urpf)
    return out


def _audit_fortigate(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for blk in re.findall(r"config\s+router\s+bgp\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?(\d+\.\d+\.\d+\.\d+)"?([\s\S]*?)\bnext\b', blk, re.I):
            peer, body = em.group(1), em.group(2)
            _emit_bgp_checks(
                out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", peer_name=peer,
                has_ttl=bool(re.search(r"set\s+ebgp-enforce-multihop|set\s+ttl-security", body, re.I)),
                has_max_pfx=bool(re.search(r"set\s+maximum-prefix\s+\d+", body, re.I)),
                has_filter=bool(re.search(r"set\s+(?:prefix-list|route-map)-(?:in|out)\s+\S+", body, re.I)),
                has_auth=bool(re.search(r"set\s+password\s+\S+", body, re.I)),
            )
    for blk in re.findall(r"config\s+router\s+ospf\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        has_passive = bool(re.search(r"set\s+passive-interface\b", blk, re.I))
        has_auth = bool(re.search(r"set\s+authentication\s+(?:md5|message-digest|text)", blk, re.I))
        if not has_passive or not has_auth:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name="fgt-ospf",
                detail=f"FortiGate OSPF on {device_name} is missing passive-interface or area/interface authentication.",
            ))
    has_copp = bool(re.search(r"config\s+firewall\s+DoS-policy|config\s+firewall\s+local-in-policy", text, re.I))
    has_urpf = bool(re.search(r"set\s+strict-src-check\s+enable", text, re.I))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", has_copp=has_copp, has_urpf=has_urpf)
    return out


def _audit_vyos(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    peers: dict[str, list[str]] = {}
    ospf_lines: list[str] = []
    for raw in text.splitlines():
        ln = raw.strip()
        m = re.match(r"set\s+protocols\s+bgp\s+(?:\d+\s+)?neighbor\s+(\S+)\s+(.+)", ln)
        if m:
            peers.setdefault(m.group(1), []).append(m.group(2))
        if re.match(r"set\s+protocols\s+ospf\b", ln):
            ospf_lines.append(ln)
    has_rpki = "protocols rpki" in text.lower()
    for peer, lines in peers.items():
        joined = " ".join(lines).lower()
        _emit_bgp_checks(
            out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="vyos", peer_name=peer,
            has_ttl=("ttl-security" in joined),
            has_max_pfx=("maximum-prefix" in joined),
            has_filter=has_rpki or ("prefix-list" in joined or "route-map" in joined),
            has_auth=("password " in joined),
        )
    if ospf_lines:
        oj = " ".join(ospf_lines).lower()
        if "passive-interface default" not in oj or "authentication" not in oj:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="vyos", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name="vyos-ospf",
                detail=f"VyOS OSPF on {device_name} is missing passive-interface default or authentication.",
            ))
    has_copp = bool(re.search(r"firewall\s+(?:ipv4\s+)?input\s+filter", text, re.I))
    has_urpf = bool(re.search(r"source-validation\s+(?:strict|loose)", text, re.I))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="vyos", has_copp=has_copp, has_urpf=has_urpf)
    return out


def _audit_mikrotik(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in re.finditer(r"add\s+([^\n]*remote\.address=[^\n]+)", text, re.I):
        ln = m.group(1)
        nm_m = re.search(r"name=(\S+)", ln, re.I)
        pname = nm_m.group(1) if nm_m else "bgp-peer"
        _emit_bgp_checks(
            out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="mikrotik", peer_name=pname,
            has_ttl=bool(re.search(r"ttl-security=yes|multihop=yes", ln, re.I)),
            has_max_pfx=bool(re.search(r"input\.limit-process-routes", ln, re.I)),
            has_filter=bool(re.search(r"(?:input|output)\.filter=\S+|rpki", ln, re.I)),
            has_auth=bool(re.search(r"tcp-md5-key=\S+", ln, re.I)),
        )
    if re.search(r"/routing\s+ospf\b", text, re.I):
        has_passive = bool(re.search(r"passive=yes", text, re.I))
        has_auth = bool(re.search(r"auth=(?:md5|sha)", text, re.I))
        if not has_passive or not has_auth:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="mikrotik", protocol="ospf",
                finding_type="ospf_missing_passive_or_auth", nist_control="SC-7", severity="medium",
                object_name="mikrotik-ospf",
                detail=f"MikroTik OSPF on {device_name} is missing passive interface template or authentication.",
            ))
    has_copp = bool(re.search(r"chain=input\b[^\n]*action=drop", text, re.I))
    has_urpf = bool(re.search(r"rp-filter=(?:strict|loose)", text, re.I))
    _emit_plane_checks(out, org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="mikrotik", has_copp=has_copp, has_urpf=has_urpf)
    return out


def detect_routing_vendor(text: str, vendor_hint: str = "") -> str:
    h = (vendor_hint or "").strip().lower()
    if "cisco" in h or "ios" in h:
        return "cisco"
    if "juniper" in h or "junos" in h or "srx" in h:
        return "junos"
    if "palo" in h or "pan" in h:
        return "panos"
    if "forti" in h:
        return "fortigate"
    if "vyos" in h:
        return "vyos"
    if "mikrotik" in h or "routeros" in h:
        return "mikrotik"

    t = (text or "").strip()
    if "/routing bgp" in t or "/routing ospf" in t or "/ip settings" in t:
        return "mikrotik"
    if "config router bgp" in t or "config router ospf" in t:
        return "fortigate"
    if "<protocol>" in t and ("<bgp>" in t or "<ospf>" in t):
        return "panos"
    if re.search(r"^set\s+protocols\s+(?:bgp|ospf)\b", t, re.I | re.M):
        if "neighbor " in t and "group " not in t:
            return "vyos"
        return "junos"
    if re.search(r"^router\s+(?:bgp|ospf)\s+\d+", t, re.I | re.M):
        return "cisco"
    return ""


def analyze_routing_hardening(
    text: str,
    *,
    vendor_hint: str = "",
    device_name: str = "device",
    org_id: int = 1,
    asset_id: int = 0,
) -> list[dict[str, Any]]:
    vend = detect_routing_vendor(text, vendor_hint)
    if not vend:
        return []
    if vend == "cisco":
        return _audit_cisco(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "junos":
        return _audit_junos(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "panos":
        return _audit_panos(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "fortigate":
        return _audit_fortigate(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "vyos":
        return _audit_vyos(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    return _audit_mikrotik(text, org_id=org_id, asset_id=asset_id, device_name=device_name)


# ------------------------------------------------------------------ Org-scoped loader & exports

def load_org_routing_audit(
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
        vend = detect_routing_vendor(body, str(a.get("vendor") or ""))
        if not vend:
            continue
        devices_audited += 1
        all_findings.extend(analyze_routing_hardening(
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
            hay = f"{f['device_name']} {f['vendor']} {f['protocol']} {f['finding_type']} {f['object_name']} {f['detail']}".lower()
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


def build_routing_audit_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    items, _ = load_org_routing_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q_text
    )
    cols = [c[0] for c in COLS_ROUTING_AUDIT]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for it in items:
        w.writerow([RHYG._csv_safe(it.get(c, "")) for c in cols])
    return buf.getvalue()


def build_routing_audit_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    items, summary = load_org_routing_audit(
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


@router.get("/network/routing-audit", response_class=HTMLResponse)
def ui_routing_audit(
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

    items, summary = load_org_routing_audit(
        allowed, target_org=org_id, vendor=v_c, finding_type=t_c, severity=s_c, q_text=q_c
    )
    return render(
        request,
        "routing_audit.html",
        u,
        items=items,
        summary=summary,
        f_vendor=v_c,
        f_type=t_c,
        f_severity=s_c,
        f_q=q_c,
    )


@router.get("/network/routing-audit/export.csv")
def ui_routing_audit_export_csv(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    body = build_routing_audit_csv(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.routing_audit.export", target=f"format=csv org={org_id}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="routing-control-plane-audit-org{org_id}.csv"'},
    )


@router.get("/network/routing-audit/export.json")
def ui_routing_audit_export_json(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    data = build_routing_audit_json(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.routing_audit.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="routing-control-plane-audit-org{org_id}.json"'},
    )


@router.get("/api/v1/network/routing-audit")
def api_routing_audit(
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

    items, summary = load_org_routing_audit(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        vendor=v_c,
        finding_type=t_c,
        severity=s_c,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(request, tok, "routing_audit", items, COLS_ROUTING_AUDIT, KEEP_ROUTING_AUDIT)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)
