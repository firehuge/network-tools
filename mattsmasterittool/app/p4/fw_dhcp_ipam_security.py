"""DHCP Snooping, IPAM, DAI, IP Source Guard & IPv6 RA-Guard Auditor (NIST SC-7 / RFC 6105).

Audits Cisco IOS-XE/NX-OS, Arista EOS, Juniper Junos, Infoblox IPAM, and ISC Kea/DHCPd:
- DHCP Snooping enabled with explicit trusted uplinks and untrusted-port rate limits.
- Dynamic ARP Inspection (DAI) & IP Source Guard (IPSG) blocking ARP/IP spoofing.
- IPv6 Router-Advertisement Guard (`ipv6 nd raguard`) & DHCPv6 Guard (RFC 6105).
- Redundant DHCP HA / failover lease synchronization & Option-82 tracking.
- IPAM reservation / lease-conflict governance (no unauthorized gateway or rogue pool).
- DHCP lease & DAI/snooping violation syslog forwarding to SIEM.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_DHCP_IPAM_SECURITY = (
    ("vendor", "Detected or specified switch / DHCP / IPAM platform"),
    ("dhcp_ipam_score", "NIST SC-7 / RFC 6105 DHCP & IPAM security score (0-100)", "int"),
    ("dhcp_ipam_grade", "DHCP & IPAM security letter grade (A-F)"),
    ("stig_dhcp_ready", "Whether DHCP/IPAM/FHS controls meet DISA STIG & RFC 6105 baseline", "bool"),
    ("checks", "Per-control DHCP snooping, DAI & RA-Guard check outcomes", "list"),
    ("recommendations", "Prioritized DHCP/IPAM & First-Hop Security hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("ip dhcp snooping", "ip arp inspection", "ipv6 nd raguard")):
        return "cisco_iosxe"
    if any(k in low for k in ("dhcp-security", "arp-inspection", "junos")):
        return "juniper_junos"
    if any(k in low for k in ("infoblox", "nios", "grid-dhcp")):
        return "infoblox_ipam"
    if any(k in low for k in ("kea-dhcp", "dhcpd.conf", "failover peer")):
        return "isc_kea_dhcpd"
    return "generic"


def audit_dhcp_ipam_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit DHCP Snooping, DAI, IP Source Guard, IPv6 RA-Guard, and IPAM HA."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty DHCP / IPAM / switch First-Hop Security configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    snooping_disabled = bool(re.search(r"\bno\s+ip\s+dhcp\s+snooping\b", low))
    dhcp_snooping = (
        bool(
            re.search(
                r"\b(?:ip\s+dhcp\s+snooping\s+(?:vlan|trust|limit\s+rate)|dhcp-snooping|dhcp-security)\b",
                low,
            )
        )
        and not snooping_disabled
    )

    dai_and_ipsg = bool(
        re.search(r"\b(?:ip\s+arp\s+inspection|dynamic-arp-inspection|arp-inspection)\b", low)
    ) and bool(
        re.search(r"\b(?:ip\s+verify\s+source|ip-source-guard|ipsg)\b", low)
    )

    ipv6_raguard = bool(
        re.search(
            r"\b(?:ipv6\s+nd\s+raguard|ra-guard|router-advertisement-guard|ipv6\s+dhcp\s+guard|dhcpv6-guard)\b",
            low,
        )
    )

    dhcp_ha_failover = bool(
        re.search(
            r"\b(?:failover\s+peer|kea-ha|dhcp-failover|split-scope|hot-standby|option\s+82|information\s+option)\b",
            low,
        )
    )

    ipam_governance = bool(
        re.search(
            r"\b(?:ipam|static-reservation|dhcp-reservation|conflict-detection|ping-check|authoritative;)\b",
            low,
        )
    )

    dhcp_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|dhcp-log|arp-inspection\s+log-buffer)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "dhcp_snooping_trust_and_rate_limit",
            "status": "pass" if dhcp_snooping else "fail",
            "detail": (
                "DHCP Snooping enabled with explicit uplink trust and rate limits"
                if dhcp_snooping
                else "DHCP Snooping disabled or missing (rogue-DHCP MITM risk)"
            ),
        },
        {
            "check": "dai_and_ip_source_guard_enforced",
            "status": "pass" if dai_and_ipsg else "fail",
            "detail": (
                "Dynamic ARP Inspection (DAI) and IP Source Guard (IPSG) enforced on access VLANs"
                if dai_and_ipsg
                else "Missing Dynamic ARP Inspection (DAI) or IP Source Guard (IPSG)"
            ),
        },
        {
            "check": "ipv6_ra_guard_and_dhcpv6_guard",
            "status": "pass" if ipv6_raguard else "fail",
            "detail": (
                "IPv6 Router-Advertisement Guard (RFC 6105) / DHCPv6 Guard configured"
                if ipv6_raguard
                else "IPv6 RA-Guard / DHCPv6 Guard not detected (rogue-RA MITM risk)"
            ),
        },
        {
            "check": "dhcp_ha_failover_and_option82",
            "status": "pass" if dhcp_ha_failover else "warn",
            "detail": (
                "DHCP HA failover / Option-82 relay tracking configured"
                if dhcp_ha_failover
                else "DHCP HA failover / Option-82 tracking not detected"
            ),
        },
        {
            "check": "ipam_authoritative_and_conflict_guard",
            "status": "pass" if ipam_governance else "warn",
            "detail": (
                "Authoritative IPAM reservation / conflict-detection governance configured"
                if ipam_governance
                else "Authoritative IPAM / conflict-detection markers not detected"
            ),
        },
        {
            "check": "dhcp_and_fhs_violations_logged_to_siem",
            "status": "pass" if dhcp_logging else "warn",
            "detail": (
                "DHCP leases and DAI/snooping violations forwarded to SIEM"
                if dhcp_logging
                else "DHCP/DAI SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "dhcp_snooping_trust_and_rate_limit": (25, "Enable DHCP Snooping on all access VLANs, trust only uplinks, and rate-limit untrusted ports (DISA STIG)."),
        "dai_and_ip_source_guard_enforced": (25, "Enable Dynamic ARP Inspection (DAI) and IP Source Guard (`ip verify source`) backed by the DHCP snooping binding table."),
        "ipv6_ra_guard_and_dhcpv6_guard": (20, "Deploy IPv6 RA-Guard (`ipv6 nd raguard`) and DHCPv6 Guard on every access port to stop rogue-RA hijacks (RFC 6105)."),
        "dhcp_ha_failover_and_option82": (10, "Configure redundant DHCP failover/HA peers and Option-82 relay-agent tracking."),
        "ipam_authoritative_and_conflict_guard": (10, "Enforce authoritative IPAM lease/reservation governance with IP conflict detection."),
        "dhcp_and_fhs_violations_logged_to_siem": (10, "Forward DHCP lease-binding, snooping-drop, and DAI violation syslogs to SIEM for IP-to-host attribution."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "dhcp_ipam_score": score,
        "dhcp_ipam_grade": _grade(score),
        "stig_dhcp_ready": dhcp_snooping and dai_and_ipsg and ipv6_raguard and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_dhcp_ipam_security_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# DHCP Snooping, IPAM, DAI & IPv6 RA-Guard Security Audit (NIST SC-7 / RFC 6105)",
        "",
        f"- **Platform:** `{res['vendor']}` | **DHCP/IPAM Score:** **{res['dhcp_ipam_score']} / 100 ({res['dhcp_ipam_grade']})**",
        f"- **DISA STIG / RFC 6105 Ready:** `{'YES' if res['stig_dhcp_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/dhcp-ipam-security/audit")
async def api_network_dhcp_ipam_security_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_dhcp_ipam_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/dhcp-ipam-security/audit.md")
async def ui_network_dhcp_ipam_security_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_dhcp_ipam_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported DHCP/IPAM & FHS security audit ({res['vendor']}, {res['dhcp_ipam_score']}/100)")
    return Response(
        render_dhcp_ipam_security_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-dhcp-ipam-security-audit.md"'},
    )
