"""Cloud Transit Gateway / Azure vWAN Hub-Spoke Inspection Auditor.

Evaluates multi-VPC/VNet transit hubs for mandatory east-west central firewall
inspection, appliance-mode symmetric AZ routing, zero uninspected direct VPC
peering bypasses, RFC 1918 blackhole routes, and SIEM Flow Log streaming.
Aligned with AWS/Azure Well-Architected Security and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TGW_INSPECT = [
    ("transit_hub", "Cloud Transit Gateway or Azure vWAN hub name", "text"),
    ("cloud_platform", "Platform (AWS TGW, Azure vWAN, GCP NCC)", "text"),
    ("spoke_to_spoke_inspected", "All spoke-to-spoke traffic forced through central inspection NGFW", "bool"),
    ("appliance_mode_symmetric", "Appliance mode / symmetric routing active across AZs", "bool"),
    ("zero_uninspected_peering", "Zero direct VPC/VNet peering links bypassing central inspection", "bool"),
    ("rfc1918_blackhole_default", "Unallocated RFC 1918 supernets blackholed in spoke route tables", "bool"),
    ("flow_logs_to_siem", "Transit hub and VPC Flow Logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cloud transit inspection findings", "text"),
]

_DEMO_TGWS = [
    {
        "transit_hub": "aws-prod-tgw-us-east-hub",
        "cloud_platform": "AWS Transit Gateway + GWLB",
        "spoke_to_spoke_inspected": True,
        "appliance_mode_symmetric": True,
        "zero_uninspected_peering": True,
        "rfc1918_blackhole_default": True,
        "flow_logs_to_siem": True,
    },
    {
        "transit_hub": "azure-dev-vwan-flat-mesh",
        "cloud_platform": "Azure Virtual WAN",
        "spoke_to_spoke_inspected": False,
        "appliance_mode_symmetric": False,
        "zero_uninspected_peering": False,
        "rfc1918_blackhole_default": False,
        "flow_logs_to_siem": False,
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


def audit_cloud_tgw_inspection(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TGWS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("spoke_to_spoke_inspected", False):
            risk += 30
            notes.append("Spoke-to-spoke traffic routes directly without central firewall inspection")
        if not item.get("appliance_mode_symmetric", False):
            risk += 20
            notes.append("Missing appliance-mode symmetric routing (cross-AZ asymmetric drop risk)")
        if not item.get("zero_uninspected_peering", False):
            risk += 20
            notes.append("Direct VPC/VNet peering bypasses central hub inspection firewall")
        if not item.get("rfc1918_blackhole_default", False):
            risk += 15
            notes.append("Unallocated RFC 1918 ranges not blackholed on spoke route tables")
        if not item.get("flow_logs_to_siem", False):
            risk += 15
            notes.append("Transit hub Flow Logs not streamed to central SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "transit_hub": str(item.get("transit_hub", "unknown")),
            "cloud_platform": str(item.get("cloud_platform", "unknown")),
            "spoke_to_spoke_inspected": bool(item.get("spoke_to_spoke_inspected", False)),
            "appliance_mode_symmetric": bool(item.get("appliance_mode_symmetric", False)),
            "zero_uninspected_peering": bool(item.get("zero_uninspected_peering", False)),
            "rfc1918_blackhole_default": bool(item.get("rfc1918_blackhole_default", False)),
            "flow_logs_to_siem": bool(item.get("flow_logs_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_transit_gateway_peering_inspection_auditor",
        "standards": ["AWS Well-Architected", "Azure Cloud Security", "NIST SP 800-53 SC-7"],
        "total_hubs": len(results),
        "critical_hubs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud Transit Gateway / Azure vWAN Hub-Spoke Inspection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Transit Hubs Audited:** {report['total_hubs']} ({report['critical_hubs']} critical)",
        "",
        "| Transit Hub | Platform | E-W Inspected | Symmetric AZ | No Bypass Peer | Flow SIEM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['transit_hub']} | {r['cloud_platform']} | "
            f"{'Yes' if r['spoke_to_spoke_inspected'] else 'No'} | "
            f"{'Yes' if r['appliance_mode_symmetric'] else 'No'} | "
            f"{'Yes' if r['zero_uninspected_peering'] else 'No'} | "
            f"{'Yes' if r['flow_logs_to_siem'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-tgw-vwan-inspection/audit")
async def api_audit_tgw_inspect(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_tgw_inspection(body.get("items"))


@router.post("/network/cloud-tgw-vwan-inspection.md", response_class=PlainTextResponse)
async def md_audit_tgw_inspect(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_tgw_inspection(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
