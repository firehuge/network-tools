"""Cloud Direct Connect, ExpressRoute, Interconnect & MPLS WAN Peering Auditor (NIST SC-7/SC-8).

Audits hybrid WAN and private cloud-interconnect edge configurations across AWS Direct Connect,
Azure ExpressRoute, GCP Cloud Interconnect, Cisco IOS-XE/ASR, Juniper MX, Arista EOS, and NGFWs:
- Layer-2/Layer-3 transit encryption (802.1AE MACsec or IPsec over Direct Connect / ExpressRoute / MPLS).
- BGP peer authentication (TCP-AO / MD5), BFD fast failover, and maximum-prefix safeguards.
- Diverse dual-circuit / multi-PoP redundancy for NIST CP-8 WAN availability.
- Strict prefix-list / AS-path route filtering to block hybrid-cloud route leaks.
- VRF / MPLS L3VPN tenant segmentation separating prod, DMZ, and OOB management traffic.
- BGP/BFD/MACsec state-change syslog & SNMP/telemetry alerting to SIEM.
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

COLS_WAN_CLOUD_INTERCONNECT = (
    ("vendor", "Detected or specified WAN / cloud-interconnect platform"),
    ("wan_interconnect_score", "NIST SC-7/SC-8 WAN & cloud-interconnect security score (0-100)", "int"),
    ("wan_interconnect_grade", "WAN & cloud-interconnect security letter grade (A-F)"),
    ("tic3_wan_ready", "Whether hybrid WAN peering meets CISA TIC 3.0 & NIST SC-7/SC-8 baseline", "bool"),
    ("checks", "Per-control WAN & cloud-interconnect security check outcomes", "list"),
    ("recommendations", "Prioritized hybrid WAN & cloud-interconnect hardening actions", "list"),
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
    if any(k in low for k in ("directconnect", "dxcon-", "virtual-interface", "aws")):
        return "aws_direct_connect"
    if any(k in low for k in ("expressroute", "microsoftpeering", "azure")):
        return "azure_expressroute"
    if any(k in low for k in ("cloud-interconnect", "vlan-attachment", "gcp")):
        return "gcp_interconnect"
    if any(k in low for k in ("router bgp", "vrf definition", "macsec")):
        return "cisco_iosxe"
    if any(k in low for k in ("routing-instances", "protocols bgp", "junos")):
        return "juniper_junos"
    return "generic"


def audit_wan_cloud_interconnect(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Direct Connect, ExpressRoute, Interconnect & MPLS WAN edge security."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty WAN / cloud-interconnect configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    transit_encrypted = bool(
        re.search(
            r"\b(?:macsec|802\.1ae|gcm-aes-256|gcm-aes-xpn-256|mka\s+policy|ipsec\s+over\s+(?:dx|expressroute|mpls)|crypto\s+ipsec|vpn-over-dx)\b",
            low,
        )
    )

    bgp_hardened = bool(
        re.search(r"\b(?:password|tcp-ao|authentication-key|md5)\b", low)
    ) and bool(
        re.search(r"\b(?:maximum-prefix|prefix-limit|fall-over\s+bfd|bfd\s+liveness)\b", low)
    )

    dual_circuit = bool(
        re.search(
            r"\b(?:secondary-circuit|redundant-peering|dual-pop|multi-az|diverse-carrier|active-active|backup-vif|second-pop|lag-id)\b",
            low,
        )
    )

    route_filtering = bool(
        re.search(
            r"\b(?:prefix-list|route-map|as-path|route-policy|import-policy|export-policy|bogon-filter)\b",
            low,
        )
    )

    vrf_segmented = bool(
        re.search(
            r"\b(?:vrf\s+definition|ip\s+vrf|routing-instances|l3vpn|route-target|vrf-forwarding)\b",
            low,
        )
    )

    wan_telemetry = bool(
        re.search(
            r"\b(?:bgp\s+log-neighbor-changes|logging\s+host|syslog|siem|flow-exporter|netflow|snmp-server\s+enable\s+traps\s+bgp)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "wan_transit_macsec_or_ipsec_encrypted",
            "status": "pass" if transit_encrypted else "fail",
            "detail": (
                "802.1AE MACsec (GCM-AES-256) or IPsec transit encryption enabled across WAN/cloud interconnect"
                if transit_encrypted
                else "No MACsec or IPsec transit encryption detected on WAN / cloud-interconnect circuit"
            ),
        },
        {
            "check": "bgp_peer_auth_bfd_and_max_prefix",
            "status": "pass" if bgp_hardened else "fail",
            "detail": (
                "BGP peer authentication (TCP-AO/MD5) with BFD/maximum-prefix guardrails configured"
                if bgp_hardened
                else "Missing BGP peer authentication or maximum-prefix/BFD protection"
            ),
        },
        {
            "check": "strict_route_filtering_and_leak_prevention",
            "status": "pass" if route_filtering else "fail",
            "detail": (
                "Prefix-list, route-map, or AS-path route filtering enforced on hybrid WAN peering"
                if route_filtering
                else "No prefix-list / route-map / AS-path filtering detected (hybrid route-leak risk)"
            ),
        },
        {
            "check": "dual_circuit_diverse_pop_redundancy",
            "status": "pass" if dual_circuit else "warn",
            "detail": (
                "Dual-circuit / diverse-PoP redundancy configured for NIST CP-8 WAN availability"
                if dual_circuit
                else "Single-circuit / single-PoP peering detected (no diverse redundancy marker)"
            ),
        },
        {
            "check": "vrf_tenant_and_zone_isolation",
            "status": "pass" if vrf_segmented else "warn",
            "detail": (
                "VRF / MPLS L3VPN segmentation separates hybrid WAN routing domains"
                if vrf_segmented
                else "VRF / L3VPN isolation not detected on WAN edge"
            ),
        },
        {
            "check": "bgp_bfd_siem_telemetry_logging",
            "status": "pass" if wan_telemetry else "warn",
            "detail": (
                "BGP neighbor state changes and WAN syslog/telemetry forwarded to SIEM"
                if wan_telemetry
                else "BGP neighbor-change logging or SIEM telemetry not detected"
            ),
        },
    ]

    weights = {
        "wan_transit_macsec_or_ipsec_encrypted": (25, "Enable 802.1AE MACsec (GCM-AES-256) or IPsec overlay encryption across Direct Connect, ExpressRoute, and MPLS circuits (NIST SC-8)."),
        "bgp_peer_auth_bfd_and_max_prefix": (20, "Configure BGP peer authentication (TCP-AO/MD5), BFD fast failover, and strict `maximum-prefix` limits on every WAN peer."),
        "strict_route_filtering_and_leak_prevention": (20, "Apply explicit inbound/outbound prefix-lists and AS-path filters to prevent hybrid-cloud route leaks and default-route hijacks."),
        "dual_circuit_diverse_pop_redundancy": (15, "Provision dual diverse-carrier / multi-PoP interconnect circuits for NIST CP-8 resilience."),
        "vrf_tenant_and_zone_isolation": (10, "Isolate production, DMZ, and management traffic into distinct VRFs / MPLS L3VPN route-targets."),
        "bgp_bfd_siem_telemetry_logging": (10, "Enable `bgp log-neighbor-changes`, BGP/BFD traps, and NetFlow/syslog forwarding to SIEM."),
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
        "wan_interconnect_score": score,
        "wan_interconnect_grade": _grade(score),
        "tic3_wan_ready": transit_encrypted and bgp_hardened and route_filtering and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_wan_cloud_interconnect_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Cloud Interconnect & MPLS WAN Peering Security Audit (NIST SC-7/SC-8)",
        "",
        f"- **Platform:** `{res['vendor']}` | **WAN Security Score:** **{res['wan_interconnect_score']} / 100 ({res['wan_interconnect_grade']})**",
        f"- **CISA TIC 3.0 / NIST SC-8 Ready:** `{'YES' if res['tic3_wan_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/wan-cloud-interconnect/audit")
async def api_network_wan_cloud_interconnect_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_wan_cloud_interconnect(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/wan-cloud-interconnect/audit.md")
async def ui_network_wan_cloud_interconnect_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_wan_cloud_interconnect(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported WAN/cloud-interconnect security audit ({res['vendor']}, {res['wan_interconnect_score']}/100)")
    return Response(
        render_wan_cloud_interconnect_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-wan-cloud-interconnect-audit.md"'},
    )
