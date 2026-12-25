"""Enterprise Multi-Cloud Transit Hub (AWS TGW / Azure vWAN / GCP NCC) Inspection Auditor.

Evaluates cloud transit hubs (AWS Transit Gateway + GWLB, Azure Virtual WAN
Secured Hub, GCP Network Connectivity Center) for forced inline NGFW east-west
inspection, symmetric appliance-mode routing, zero direct VPC-peering bypasses,
route-table drift guardrails, and SIEM transit-flow logging.
Aligned with NIST SP 800-53 SC-7, AWS Well-Architected Security Pillar, and CSA CCM.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TRANSIT_HUB = [
    ("transit_hub", "Cloud transit hub or region interconnect name", "text"),
    ("cloud_platform", "Platform (AWS TGW + GWLB, Azure vWAN Secured Hub, GCP NCC + Cloud NGFW)", "text"),
    ("inline_ngfw_ew_inspection", "Prod-to-nonprod & spoke-to-spoke traffic forced through inline NGFW inspection", "bool"),
    ("appliance_mode_symmetric_flow", "Appliance-mode / symmetric-AZ routing enabled to prevent stateful TCP drops", "bool"),
    ("no_direct_vpc_peering_bypass", "SCP/Azure Policy blocks unauthorized direct VPC/VNet peering around the hub", "bool"),
    ("route_table_iac_drift_locked", "Transit route tables managed exclusively via IaC with drift-detection alarms", "bool"),
    ("transit_flow_logs_siem", "TGW/vWAN flow logs and inline NGFW east-west blocks streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multi-cloud transit hub east-west inspection findings", "text"),
]

_DEMO_HUB = [
    {
        "transit_hub": "aws-us-east-1-tgw-gwlb-inspection",
        "cloud_platform": "AWS Transit Gateway + GWLB + VM-Series NGFW",
        "inline_ngfw_ew_inspection": True,
        "appliance_mode_symmetric_flow": True,
        "no_direct_vpc_peering_bypass": True,
        "route_table_iac_drift_locked": True,
        "transit_flow_logs_siem": True,
    },
    {
        "transit_hub": "flat-spoke-peering-no-inspection",
        "cloud_platform": "Full-Mesh VPC Peering (Zero Inline E-W Inspection)",
        "inline_ngfw_ew_inspection": False,
        "appliance_mode_symmetric_flow": False,
        "no_direct_vpc_peering_bypass": False,
        "route_table_iac_drift_locked": False,
        "transit_flow_logs_siem": False,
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


def audit_multicloud_transit_hub(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HUB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("inline_ngfw_ew_inspection", False):
            risk += 30
            notes.append("Spoke-to-spoke and prod-to-dev traffic traverses transit hub uninspected")
        if not item.get("no_direct_vpc_peering_bypass", False):
            risk += 25
            notes.append("No cloud org guardrail preventing direct VPC/VNet peering bypasses")
        if not item.get("appliance_mode_symmetric_flow", False):
            risk += 15
            notes.append("Missing appliance-mode symmetric routing causes asymmetric stateful FW bypass/drops")
        if not item.get("route_table_iac_drift_locked", False):
            risk += 15
            notes.append("Manual console route-table edits can silently bypass inspection VPC")
        if not item.get("transit_flow_logs_siem", False):
            risk += 15
            notes.append("Transit hub flow logs and NGFW east-west blocks not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "transit_hub": str(item.get("transit_hub", "unknown")),
            "cloud_platform": str(item.get("cloud_platform", "unknown")),
            "inline_ngfw_ew_inspection": bool(item.get("inline_ngfw_ew_inspection", False)),
            "appliance_mode_symmetric_flow": bool(item.get("appliance_mode_symmetric_flow", False)),
            "no_direct_vpc_peering_bypass": bool(item.get("no_direct_vpc_peering_bypass", False)),
            "route_table_iac_drift_locked": bool(item.get("route_table_iac_drift_locked", False)),
            "transit_flow_logs_siem": bool(item.get("transit_flow_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_multicloud_transit_hub_inspection_east_west_auditor",
        "standards": ["NIST SP 800-53 SC-7", "AWS Well-Architected Security", "CSA CCM v4"],
        "total_hubs": len(results),
        "critical_hubs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Multi-Cloud Transit Hub (TGW / vWAN / NCC) East-West Inspection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Transit Hubs Audited:** {report['total_hubs']} ({report['critical_hubs']} critical)",
        "",
        "| Transit Hub | Platform | Inline NGFW | Sym Flow | No Peering Bypass | IaC Locked | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['transit_hub']} | {r['cloud_platform']} | "
            f"{'Yes' if r['inline_ngfw_ew_inspection'] else 'No'} | "
            f"{'Yes' if r['appliance_mode_symmetric_flow'] else 'No'} | "
            f"{'Yes' if r['no_direct_vpc_peering_bypass'] else 'No'} | "
            f"{'Yes' if r['route_table_iac_drift_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/multicloud-transit-hub-ew-inspect/audit")
async def api_audit_transit_hub(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_multicloud_transit_hub(body.get("items"))


@router.post("/network/multicloud-transit-hub-ew-inspect.md", response_class=PlainTextResponse)
async def md_audit_transit_hub(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_multicloud_transit_hub(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
