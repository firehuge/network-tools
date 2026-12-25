"""Smart Building BMS (BACnet/IP, HVAC, Elevator & Badge Access) VLAN Auditor.

Evaluates physical facility and building-automation networks for non-routable
BMS VLAN isolation, zero routing to corporate/PCI/server zones, JIT PAM-only
vendor maintenance access, PoE port 802.1X/MAC-pinning on exposed jacks, and
new-MAC anomaly alerts.
Aligned with NIST SP 800-82 and ISA/IEC 62443.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BMS_VLAN = [
    ("facility_bms", "Building or campus BMS network zone name", "text"),
    ("subsystems", "Subsystems (BACnet HVAC, Lenel Badge, Elevator, Lighting)", "text"),
    ("nonroutable_bms_vlan", "BACnet/HVAC/badge controllers isolated on dedicated BMS VLAN", "bool"),
    ("zero_corp_pci_routing", "Firewall blocks all BMS-to-corporate, server and PCI routing", "bool"),
    ("vendor_jit_pam_only", "HVAC/elevator vendor remote access strictly via JIT PAM broker", "bool"),
    ("exposed_poe_mac_pinned", "Hallway/ceiling PoE ports enforce 802.1X or strict MAC-pinning", "bool"),
    ("rogue_mac_siem_alert", "New or swapped MAC addresses on BMS ports alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BMS/HVAC/badge VLAN isolation findings", "text"),
]

_DEMO_BMS = [
    {
        "facility_bms": "hq-tower-bms-ot-vrf",
        "subsystems": "BACnet/SC HVAC + Lenel Badge + Otis",
        "nonroutable_bms_vlan": True,
        "zero_corp_pci_routing": True,
        "vendor_jit_pam_only": True,
        "exposed_poe_mac_pinned": True,
        "rogue_mac_siem_alert": True,
    },
    {
        "facility_bms": "branch-hvac-corp-flat-vlan",
        "subsystems": "Unencrypted BACnet/IP + Badge Reader",
        "nonroutable_bms_vlan": False,
        "zero_corp_pci_routing": False,
        "vendor_jit_pam_only": False,
        "exposed_poe_mac_pinned": False,
        "rogue_mac_siem_alert": False,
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


def audit_bms_hvac_badge_vlan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BMS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nonroutable_bms_vlan", False):
            risk += 25
            notes.append("BMS/HVAC/badge controllers share corporate or server VLAN")
        if not item.get("zero_corp_pci_routing", False):
            risk += 25
            notes.append("BMS VLAN has routable path into corporate/PCI networks")
        if not item.get("vendor_jit_pam_only", False):
            risk += 20
            notes.append("HVAC/facilities vendor uses always-on VPN instead of JIT PAM")
        if not item.get("exposed_poe_mac_pinned", False):
            risk += 15
            notes.append("Exposed hallway/ceiling PoE jacks lack 802.1X or MAC-pinning")
        if not item.get("rogue_mac_siem_alert", False):
            risk += 15
            notes.append("No SIEM alert on unauthorized device swap on BMS switchports")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "facility_bms": str(item.get("facility_bms", "unknown")),
            "subsystems": str(item.get("subsystems", "unknown")),
            "nonroutable_bms_vlan": bool(item.get("nonroutable_bms_vlan", False)),
            "zero_corp_pci_routing": bool(item.get("zero_corp_pci_routing", False)),
            "vendor_jit_pam_only": bool(item.get("vendor_jit_pam_only", False)),
            "exposed_poe_mac_pinned": bool(item.get("exposed_poe_mac_pinned", False)),
            "rogue_mac_siem_alert": bool(item.get("rogue_mac_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_building_bms_bacnet_hvac_badge_vlan_auditor",
        "standards": ["NIST SP 800-82", "ISA/IEC 62443"],
        "total_facilities": len(results),
        "critical_facilities": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Smart Building BMS (BACnet/IP, HVAC & Badge) VLAN Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Facilities Audited:** {report['total_facilities']} ({report['critical_facilities']} critical)",
        "",
        "| Facility BMS | Subsystems | BMS VLAN | No Corp Route | JIT PAM | MAC Pin | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['facility_bms']} | {r['subsystems']} | "
            f"{'Yes' if r['nonroutable_bms_vlan'] else 'No'} | "
            f"{'Yes' if r['zero_corp_pci_routing'] else 'No'} | "
            f"{'Yes' if r['vendor_jit_pam_only'] else 'No'} | "
            f"{'Yes' if r['exposed_poe_mac_pinned'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bms-bacnet-hvac-badge-vlan/audit")
async def api_audit_bms_vlan(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bms_hvac_badge_vlan(body.get("items"))


@router.post("/network/bms-bacnet-hvac-badge-vlan.md", response_class=PlainTextResponse)
async def md_audit_bms_vlan(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bms_hvac_badge_vlan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
