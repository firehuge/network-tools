"""Enterprise Campus Access-Switch L2 Hardening (802.1X, DHCP Snooping & DAI) Auditor.

Evaluates enterprise access switches for mandatory IEEE 802.1X/MAB dynamic
VLAN/dACL enforcement on 100% of wall-jack ports (unused ports shut down),
DHCP Snooping + Dynamic ARP Inspection (DAI) + IP Source Guard defeating MITM
and rogue DHCP servers, sticky/max-MAC port-security caps, strict voice/data
VLAN separation (DTP disabled), and SIEM DAI-drop/errdisable alerting.
Aligned with DISA L2 Switch STIG, CIS Network Device Benchmark & NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CAMPUS_L2 = [
    ("access_switch_site", "Enterprise campus or branch access-switch Layer-2 security domain", "text"),
    ("switch_platform_stack", "Access Switch Stack (Cisco Catalyst 9300, Aruba CX 6300, Juniper EX4400)", "text"),
    ("dot1x_mab_unused_ports_shut", "IEEE 802.1X/MAB dynamic VLAN/dACL active on 100% of live ports; unused wall jacks shut", "bool"),
    ("dhcp_snooping_dai_ipsg_active", "DHCP Snooping, Dynamic ARP Inspection (DAI) & IP Source Guard block rogue DHCP/ARP MITM", "bool"),
    ("port_security_max_mac_capped", "Port-security max-MAC limits prevent unauthorized mini-switches and CAM-table flooding", "bool"),
    ("dtp_off_native_vlan_isolated", "DTP disabled, native VLAN pruned/unused and Voice/Data VLANs strictly segmented", "bool"),
    ("dai_drop_errdisable_siem", "DAI ARP-spoof drops, DHCP-snooping blocks and port-security errdisables alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified campus access-switch L2 802.1X, DHCP snooping & DAI findings", "text"),
]

_DEMO_CAMPUS_L2 = [
    {
        "access_switch_site": "hq-campus-cat9300-dot1x-dai-hardened",
        "switch_platform_stack": "Cisco Catalyst 9300 + ISE (802.1X Closed + DHCP Snooping + DAI + IPSG + DTP Off)",
        "dot1x_mab_unused_ports_shut": True,
        "dhcp_snooping_dai_ipsg_active": True,
        "port_security_max_mac_capped": True,
        "dtp_off_native_vlan_isolated": True,
        "dai_drop_errdisable_siem": True,
    },
    {
        "access_switch_site": "legacy-branch-open-walljacks-no-dai",
        "switch_platform_stack": "Default Access Switches (Open Lobby Ports / No DHCP Snooping or DAI / VLAN 1 Native)",
        "dot1x_mab_unused_ports_shut": False,
        "dhcp_snooping_dai_ipsg_active": False,
        "port_security_max_mac_capped": False,
        "dtp_off_native_vlan_isolated": False,
        "dai_drop_errdisable_siem": False,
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


def audit_campus_l2_dot1x_snooping_dai(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CAMPUS_L2
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dot1x_mab_unused_ports_shut", False):
            risk += 30
            notes.append("Unauthenticated open wall jacks let walk-in attackers plug in rogue drop-boxes directly onto corporate LAN")
        if not item.get("dhcp_snooping_dai_ipsg_active", False):
            risk += 25
            notes.append("Missing DHCP Snooping & DAI enables trivial LAN ARP-spoofing, Responder MITM & rogue DHCP hijacking")
        if not item.get("dtp_off_native_vlan_isolated", False):
            risk += 20
            notes.append("Active DTP and default VLAN 1 native trunks risk double-tagged VLAN hopping into management/voice VLANs")
        if not item.get("port_security_max_mac_capped", False):
            risk += 15
            notes.append("Uncapped port MAC tables allow CAM-overflow switch fail-open sniffing & shadow desk switches")
        if not item.get("dai_drop_errdisable_siem", False):
            risk += 10
            notes.append("Layer-2 ARP-spoofing drops and port-security violations not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "access_switch_site": str(item.get("access_switch_site", "unknown")),
            "switch_platform_stack": str(item.get("switch_platform_stack", "unknown")),
            "dot1x_mab_unused_ports_shut": bool(item.get("dot1x_mab_unused_ports_shut", False)),
            "dhcp_snooping_dai_ipsg_active": bool(item.get("dhcp_snooping_dai_ipsg_active", False)),
            "port_security_max_mac_capped": bool(item.get("port_security_max_mac_capped", False)),
            "dtp_off_native_vlan_isolated": bool(item.get("dtp_off_native_vlan_isolated", False)),
            "dai_drop_errdisable_siem": bool(item.get("dai_drop_errdisable_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_branch_lan_dot1x_mab_port_security_dhcp_snooping_dai_auditor",
        "standards": ["DISA L2 Switch STIG", "CIS Network Device Benchmark", "NIST SP 800-53 SC-7"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Campus Access-Switch L2 Hardening (802.1X, DHCP Snooping & DAI) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Access Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Access Site | Stack | 802.1X/Shut | Snoop/DAI | Max-MAC | DTP Off | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['access_switch_site']} | {r['switch_platform_stack']} | "
            f"{'Yes' if r['dot1x_mab_unused_ports_shut'] else 'No'} | "
            f"{'Yes' if r['dhcp_snooping_dai_ipsg_active'] else 'No'} | "
            f"{'Yes' if r['port_security_max_mac_capped'] else 'No'} | "
            f"{'Yes' if r['dtp_off_native_vlan_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/campus-l2-dot1x-snooping-dai-sec/audit")
async def api_audit_campus_l2(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_campus_l2_dot1x_snooping_dai(body.get("items"))


@router.post("/network/campus-l2-dot1x-snooping-dai-sec.md", response_class=PlainTextResponse)
async def md_audit_campus_l2(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_campus_l2_dot1x_snooping_dai(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
