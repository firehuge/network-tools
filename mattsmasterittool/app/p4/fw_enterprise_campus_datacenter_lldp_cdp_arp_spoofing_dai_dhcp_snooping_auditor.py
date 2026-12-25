"""Enterprise Campus & DC Layer-2 DAI, DHCP Snooping, BPDU Guard & LLDP/CDP Auditor.

Evaluates access and leaf switches (Cisco Catalyst/Nexus, Arista EOS, Juniper
EX, Aruba CX) for DHCP Snooping with trusted uplinks only, Dynamic ARP
Inspection (DAI) + IP Source Guard blocking L2 MITM/ARP-spoofing, BPDU/Root
Guard preventing rogue STP takeover, LLDP/CDP suppression on untrusted ports,
and SIEM errdisable/ARP-violation alerting.
Aligned with DISA STIG Layer-2 Switch SRG and CIS Network Device Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_L2_DAI = [
    ("switch_cohort", "Enterprise campus access or data-center leaf switch cohort name", "text"),
    ("switch_platform", "Switch OS (Cisco Catalyst IOS-XE, Arista EOS, Juniper Junos EX, Aruba CX)", "text"),
    ("dhcp_snooping_trusted_uplinks", "DHCP Snooping enabled on all user/IoT VLANs with only uplink trunks trusted", "bool"),
    ("dai_and_ip_source_guard", "Dynamic ARP Inspection (DAI) + IP Source Guard block rogue ARP spoofing/MITM", "bool"),
    ("bpdu_root_guard_access_ports", "BPDU Guard + Root Guard enforced on all edge/access ports against rogue STP", "bool"),
    ("lldp_cdp_disabled_untrusted", "LLDP and CDP disabled on untrusted/public/external-facing ports (no recon leak)", "bool"),
    ("l2_arp_bpdu_drops_siem", "DAI drops, DHCP-snooping violations and BPDU-guard errdisables stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Layer-2 DAI, DHCP Snooping, BPDU Guard & LLDP/CDP findings", "text"),
]

_DEMO_L2_DAI = [
    {
        "switch_cohort": "hq-campus-cat9300-l2-hardened",
        "switch_platform": "Cisco Catalyst 9300 IOS-XE (DHCP Snooping + DAI + BPDU Guard + No Ext CDP)",
        "dhcp_snooping_trusted_uplinks": True,
        "dai_and_ip_source_guard": True,
        "bpdu_root_guard_access_ports": True,
        "lldp_cdp_disabled_untrusted": True,
        "l2_arp_bpdu_drops_siem": True,
    },
    {
        "switch_cohort": "warehouse-unhardened-access-switches",
        "switch_platform": "Unhardened Access Closet (No DAI / No DHCP Snooping / Open STP & CDP)",
        "dhcp_snooping_trusted_uplinks": False,
        "dai_and_ip_source_guard": False,
        "bpdu_root_guard_access_ports": False,
        "lldp_cdp_disabled_untrusted": False,
        "l2_arp_bpdu_drops_siem": False,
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


def audit_l2_dai_dhcp_snooping_lldp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_L2_DAI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dai_and_ip_source_guard", False):
            risk += 30
            notes.append("Missing Dynamic ARP Inspection (DAI) allows L2 ARP-spoofing/Responder MITM on VLANs")
        if not item.get("dhcp_snooping_trusted_uplinks", False):
            risk += 25
            notes.append("Missing DHCP Snooping allows rogue DHCP server gateway hijacking on access ports")
        if not item.get("bpdu_root_guard_access_ports", False):
            risk += 20
            notes.append("Missing BPDU/Root Guard allows rogue switch Spanning-Tree topology hijack/DoS")
        if not item.get("lldp_cdp_disabled_untrusted", False):
            risk += 15
            notes.append("LLDP/CDP broadcasting switch OS version, mgmt IP and VLAN IDs on untrusted ports")
        if not item.get("l2_arp_bpdu_drops_siem", False):
            risk += 10
            notes.append("L2 DAI/DHCP-snooping/BPDU security violations not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "switch_cohort": str(item.get("switch_cohort", "unknown")),
            "switch_platform": str(item.get("switch_platform", "unknown")),
            "dhcp_snooping_trusted_uplinks": bool(item.get("dhcp_snooping_trusted_uplinks", False)),
            "dai_and_ip_source_guard": bool(item.get("dai_and_ip_source_guard", False)),
            "bpdu_root_guard_access_ports": bool(item.get("bpdu_root_guard_access_ports", False)),
            "lldp_cdp_disabled_untrusted": bool(item.get("lldp_cdp_disabled_untrusted", False)),
            "l2_arp_bpdu_drops_siem": bool(item.get("l2_arp_bpdu_drops_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_campus_datacenter_lldp_cdp_arp_spoofing_dai_dhcp_snooping_auditor",
        "standards": ["DISA STIG L2 Switch SRG", "CIS Network Device Benchmarks"],
        "total_cohorts": len(results),
        "critical_cohorts": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Campus & DC Layer-2 DAI, DHCP Snooping, BPDU Guard & LLDP/CDP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Switch Cohorts Audited:** {report['total_cohorts']} ({report['critical_cohorts']} critical)",
        "",
        "| Switch Cohort | Platform | DHCP Snoop | DAI+IPSG | BPDU Guard | No Ext LLDP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['switch_cohort']} | {r['switch_platform']} | "
            f"{'Yes' if r['dhcp_snooping_trusted_uplinks'] else 'No'} | "
            f"{'Yes' if r['dai_and_ip_source_guard'] else 'No'} | "
            f"{'Yes' if r['bpdu_root_guard_access_ports'] else 'No'} | "
            f"{'Yes' if r['lldp_cdp_disabled_untrusted'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/l2-dai-dhcp-snooping-lldp-guard/audit")
async def api_audit_l2_dai(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_l2_dai_dhcp_snooping_lldp(body.get("items"))


@router.post("/network/l2-dai-dhcp-snooping-lldp-guard.md", response_class=PlainTextResponse)
async def md_audit_l2_dai(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_l2_dai_dhcp_snooping_lldp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
