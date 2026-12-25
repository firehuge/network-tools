"""Enterprise Data-Center BGP EVPN-VXLAN Underlay Auth & MAC-Mobility Auditor.

Evaluates spine-leaf data-center fabrics (Arista EOS, Cisco NX-OS, Juniper
Junos) for MD5/TCP-AO authenticated eBGP underlay & EVPN overlay sessions,
strict VTEP loopback ACLs blocking rogue VXLAN (UDP/4789) injection, duplicate
MAC-mobility suppression, ARP-suppression & BUM storm-control, and SIEM alerts.
Aligned with NIST SP 800-53 SC-7, RFC 7432 EVPN & Data-Center Fabric Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EVPN_VXLAN = [
    ("dc_evpn_fabric", "Enterprise spine-leaf data-center BGP EVPN-VXLAN fabric name", "text"),
    ("fabric_os_stack", "DC Fabric Stack (Arista EOS CVP, Cisco NX-OS NDFC, Juniper Apstra EVPN)", "text"),
    ("bgp_underlay_evpn_auth_on", "All spine-leaf eBGP underlay & EVPN overlay sessions enforce TCP-AO or MD5 auth", "bool"),
    ("vtep_udp4789_acl_locked", "Strict VTEP loopback ACLs block unauthorized UDP/4789 VXLAN packet injection", "bool"),
    ("mac_mobility_dup_suppression", "EVPN duplicate-MAC mobility suppression and freeze-timers prevent L2 loops & spoofing", "bool"),
    ("arp_suppression_bum_storm_ctrl", "EVPN ARP/ND suppression and leaf BUM storm-control thresholds enforced on all access ports", "bool"),
    ("vtep_flap_dupmac_siem", "BGP EVPN peer flaps, duplicate-MAC freezes and VXLAN ACL drops stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DC BGP EVPN-VXLAN underlay & MAC-mobility security findings", "text"),
]

_DEMO_EVPN = [
    {
        "dc_evpn_fabric": "dc-east-arista-evpn-vxlan-hardened",
        "fabric_os_stack": "Arista EOS + CloudVision (TCP-AO BGP + VTEP ACL + Dup-MAC Freeze + ARP Suppress)",
        "bgp_underlay_evpn_auth_on": True,
        "vtep_udp4789_acl_locked": True,
        "mac_mobility_dup_suppression": True,
        "arp_suppression_bum_storm_ctrl": True,
        "vtep_flap_dupmac_siem": True,
    },
    {
        "dc_evpn_fabric": "dc-west-open-vxlan-no-bgp-auth",
        "fabric_os_stack": "Default EVPN Fabric (Unauthenticated BGP / Open UDP 4789 / No Dup-MAC Guard)",
        "bgp_underlay_evpn_auth_on": False,
        "vtep_udp4789_acl_locked": False,
        "mac_mobility_dup_suppression": False,
        "arp_suppression_bum_storm_ctrl": False,
        "vtep_flap_dupmac_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_dc_evpn_vxlan_underlay(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("vtep_udp4789_acl_locked", False):
            risk += 30
            notes.append("Unfiltered UDP/4789 VXLAN allows spoofed VTEP injection across isolated tenant VNIs")
        if not item.get("bgp_underlay_evpn_auth_on", False):
            risk += 25
            notes.append("Unauthenticated spine-leaf BGP/EVPN peering permits route/VNI hijacking on underlay")
        if not item.get("mac_mobility_dup_suppression", False):
            risk += 20
            notes.append("Missing EVPN duplicate-MAC suppression risks fabric-wide L2 loops & MAC-spoof hijacks")
        if not item.get("arp_suppression_bum_storm_ctrl", False):
            risk += 15
            notes.append("Missing ARP suppression & BUM storm-control risks broadcast storms across stretched VLANs")
        if not item.get("vtep_flap_dupmac_siem", False):
            risk += 10
            notes.append("EVPN peer flaps and duplicate-MAC security events not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dc_evpn_fabric": str(item.get("dc_evpn_fabric", "unknown")),
            "fabric_os_stack": str(item.get("fabric_os_stack", "unknown")),
            "bgp_underlay_evpn_auth_on": bool(item.get("bgp_underlay_evpn_auth_on", False)),
            "vtep_udp4789_acl_locked": bool(item.get("vtep_udp4789_acl_locked", False)),
            "mac_mobility_dup_suppression": bool(item.get("mac_mobility_dup_suppression", False)),
            "arp_suppression_bum_storm_ctrl": bool(item.get("arp_suppression_bum_storm_ctrl", False)),
            "vtep_flap_dupmac_siem": bool(item.get("vtep_flap_dupmac_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dc_evpn_vxlan_bgp_underlay_mac_mobility_storm_auditor",
        "standards": ["NIST SP 800-53 SC-7", "RFC 7432 EVPN", "Enterprise DC Fabric Hardening"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Data-Center BGP EVPN-VXLAN Underlay Auth & MAC-Mobility Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DC Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| DC Fabric | Stack | BGP Auth | VTEP ACL | Dup-MAC | ARP/BUM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dc_evpn_fabric']} | {r['fabric_os_stack']} | "
            f"{'Yes' if r['bgp_underlay_evpn_auth_on'] else 'No'} | "
            f"{'Yes' if r['vtep_udp4789_acl_locked'] else 'No'} | "
            f"{'Yes' if r['mac_mobility_dup_suppression'] else 'No'} | "
            f"{'Yes' if r['arp_suppression_bum_storm_ctrl'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dc-evpn-vxlan-underlay-mac-sec/audit")
async def api_audit_dc_evpn(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dc_evpn_vxlan_underlay(body.get("items"))


@router.post("/network/dc-evpn-vxlan-underlay-mac-sec.md", response_class=PlainTextResponse)
async def md_audit_dc_evpn(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dc_evpn_vxlan_underlay(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
