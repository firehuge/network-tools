"""Enterprise Multi-Cloud Hub-and-Spoke Transit Gateway Inspection Auditor.

Evaluates cloud transit backbones (AWS TGW + GWLB, Azure Virtual WAN Secured
Hub, GCP Network Connectivity Center) for mandatory symmetric NGFW inspection
on spoke-to-spoke & egress flows (zero uninspected VPC/VNet peering bypasses),
appliance-mode symmetric routing, prod/non-prod route-table isolation, IaC
route-propagation guardrails, and SIEM hub-bypass alerting.
Aligned with AWS Security Reference Architecture, Azure vWAN & NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CLOUD_TGW = [
    ("cloud_transit_hub", "Enterprise cloud transit hub (AWS TGW, Azure vWAN, GCP NCC)", "text"),
    ("transit_stack", "Cloud Transit Stack (AWS TGW+GWLB+VM-Series, Azure vWAN Secured Hub, GCP NCC)", "text"),
    ("spoke_ew_ngfw_inspected", "100% of spoke-to-spoke east-west and egress traffic forced through central NGFW hub", "bool"),
    ("zero_unapproved_vpc_peering", "Zero direct VPC/VNet peerings bypass the central transit inspection firewall", "bool"),
    ("symmetric_appliance_mode_on", "TGW Appliance Mode / symmetric GWLB flow-hashing enabled preventing asymmetric drops", "bool"),
    ("prod_nonprod_rt_isolated", "Separate transit route tables strictly isolate prod, non-prod and DMZ spoke environments", "bool"),
    ("transit_route_drift_siem", "Unauthorized VPC peering creation or transit route-table changes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multi-cloud transit hub-and-spoke firewall inspection findings", "text"),
]

_DEMO_TGW = [
    {
        "cloud_transit_hub": "aws-prod-tgw-gwlb-vmseries-hub",
        "transit_stack": "AWS TGW + GWLB + PAN-OS VM-Series (Appliance Mode + Zero Direct Peering + Prod RT)",
        "spoke_ew_ngfw_inspected": True,
        "zero_unapproved_vpc_peering": True,
        "symmetric_appliance_mode_on": True,
        "prod_nonprod_rt_isolated": True,
        "transit_route_drift_siem": True,
    },
    {
        "cloud_transit_hub": "legacy-flat-tgw-direct-peered-vpcs",
        "transit_stack": "Flat Default-Propagation TGW (No Inspection Hub / Direct Dev-to-Prod VPC Peering)",
        "spoke_ew_ngfw_inspected": False,
        "zero_unapproved_vpc_peering": False,
        "symmetric_appliance_mode_on": False,
        "prod_nonprod_rt_isolated": False,
        "transit_route_drift_siem": False,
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


def audit_multicloud_tgw_vwan_hub(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TGW
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("spoke_ew_ngfw_inspected", False):
            risk += 30
            notes.append("Uninspected spoke-to-spoke transit routing allows unrestricted cloud lateral movement")
        if not item.get("zero_unapproved_vpc_peering", False):
            risk += 25
            notes.append("Shadow direct VPC/VNet peerings silently bypass central cloud firewall inspection")
        if not item.get("prod_nonprod_rt_isolated", False):
            risk += 20
            notes.append("Flat transit route-table propagation allows compromised dev spokes to reach prod VPCs")
        if not item.get("symmetric_appliance_mode_on", False):
            risk += 15
            notes.append("Missing TGW Appliance Mode causes asymmetric AZ routing drops and broken stateful IPS")
        if not item.get("transit_route_drift_siem", False):
            risk += 10
            notes.append("Unauthorized transit route modifications and new VPC peerings not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_transit_hub": str(item.get("cloud_transit_hub", "unknown")),
            "transit_stack": str(item.get("transit_stack", "unknown")),
            "spoke_ew_ngfw_inspected": bool(item.get("spoke_ew_ngfw_inspected", False)),
            "zero_unapproved_vpc_peering": bool(item.get("zero_unapproved_vpc_peering", False)),
            "symmetric_appliance_mode_on": bool(item.get("symmetric_appliance_mode_on", False)),
            "prod_nonprod_rt_isolated": bool(item.get("prod_nonprod_rt_isolated", False)),
            "transit_route_drift_siem": bool(item.get("transit_route_drift_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_multi_cloud_transit_gateway_hub_spoke_inspection_auditor",
        "standards": ["AWS Security Reference Architecture", "Azure vWAN Baseline", "NIST SP 800-53 SC-7"],
        "total_hubs": len(results),
        "critical_hubs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Multi-Cloud Hub-and-Spoke Transit Gateway Inspection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Transit Hubs Audited:** {report['total_hubs']} ({report['critical_hubs']} critical)",
        "",
        "| Transit Hub | Stack | E-W NGFW | No Bypass Peer | Appliance Mode | Prod RT Iso | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_transit_hub']} | {r['transit_stack']} | "
            f"{'Yes' if r['spoke_ew_ngfw_inspected'] else 'No'} | "
            f"{'Yes' if r['zero_unapproved_vpc_peering'] else 'No'} | "
            f"{'Yes' if r['symmetric_appliance_mode_on'] else 'No'} | "
            f"{'Yes' if r['prod_nonprod_rt_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/multicloud-tgw-vwan-hub-inspection/audit")
async def api_audit_cloud_tgw(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_multicloud_tgw_vwan_hub(body.get("items"))


@router.post("/network/multicloud-tgw-vwan-hub-inspection.md", response_class=PlainTextResponse)
async def md_audit_cloud_tgw(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_multicloud_tgw_vwan_hub(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
