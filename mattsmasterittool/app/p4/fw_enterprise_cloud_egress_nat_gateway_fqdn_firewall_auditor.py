"""Enterprise Multi-Cloud Egress NAT & Centralized Inspection VPC Firewall Auditor.

Evaluates AWS/Azure/GCP cloud egress architectures for centralized hub-and-spoke
inspection routing (zero direct IGW bypass from private workloads), stateful
FQDN + Suricata/IPS filtering, static partner-allowlisted egress IPs, TGW
appliance-mode symmetry, and SIEM flow/firewall logging.
Aligned with AWS Well-Architected Security, CIS Cloud Benchmarks, and NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CLOUD_EGRESS = [
    ("cloud_hub", "Cloud inspection VPC/VNet hub or egress transit domain", "text"),
    ("cloud_fw_stack", "Stack (AWS Network Firewall + TGW, Azure Firewall Premium, GCP Cloud NGFW)", "text"),
    ("central_inspection_no_igw_bypass", "All spoke private subnets route 0.0.0.0/0 through central inspection hub (no direct IGW)", "bool"),
    ("stateful_fqdn_ips_filtering", "Egress firewall enforces strict FQDN allowlists + Suricata/IDPS signatures", "bool"),
    ("appliance_mode_symmetric_routing", "Multi-AZ Transit Gateway/Hub enforces appliance-mode symmetric flow pinning", "bool"),
    ("static_egress_ip_governed", "Outbound B2B traffic exits via governed static EIPs with zero unmanaged NAT", "bool"),
    ("cloud_fw_flow_logs_siem", "VPC/VNet Flow Logs and stateful Network Firewall alert logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multi-cloud egress NAT & inspection firewall findings", "text"),
]

_DEMO_CLOUD_EGRESS = [
    {
        "cloud_hub": "aws-prod-us-east-tgw-inspection-hub",
        "cloud_fw_stack": "AWS Network Firewall + TGW Appliance Mode + Suricata",
        "central_inspection_no_igw_bypass": True,
        "stateful_fqdn_ips_filtering": True,
        "appliance_mode_symmetric_routing": True,
        "static_egress_ip_governed": True,
        "cloud_fw_flow_logs_siem": True,
    },
    {
        "cloud_hub": "dev-spoke-direct-nat-unfiltered",
        "cloud_fw_stack": "Per-VPC Direct NAT Gateway (No FQDN/IPS Filter)",
        "central_inspection_no_igw_bypass": False,
        "stateful_fqdn_ips_filtering": False,
        "appliance_mode_symmetric_routing": False,
        "static_egress_ip_governed": False,
        "cloud_fw_flow_logs_siem": False,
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


def audit_cloud_egress_central_fw(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CLOUD_EGRESS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("central_inspection_no_igw_bypass", False):
            risk += 30
            notes.append("Spoke VPCs bypass central inspection hub via direct IGW or unmanaged NAT")
        if not item.get("stateful_fqdn_ips_filtering", False):
            risk += 25
            notes.append("Cloud egress lacks stateful FQDN allowlisting and IPS/Suricata inspection")
        if not item.get("appliance_mode_symmetric_routing", False):
            risk += 15
            notes.append("Multi-AZ transit lacks appliance-mode symmetry (dropped stateful inspection)")
        if not item.get("static_egress_ip_governed", False):
            risk += 15
            notes.append("Outbound cloud egress IPs unmanaged or ephemeral across B2B partners")
        if not item.get("cloud_fw_flow_logs_siem", False):
            risk += 15
            notes.append("Cloud VPC Flow Logs and stateful firewall alerts not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_hub": str(item.get("cloud_hub", "unknown")),
            "cloud_fw_stack": str(item.get("cloud_fw_stack", "unknown")),
            "central_inspection_no_igw_bypass": bool(item.get("central_inspection_no_igw_bypass", False)),
            "stateful_fqdn_ips_filtering": bool(item.get("stateful_fqdn_ips_filtering", False)),
            "appliance_mode_symmetric_routing": bool(item.get("appliance_mode_symmetric_routing", False)),
            "static_egress_ip_governed": bool(item.get("static_egress_ip_governed", False)),
            "cloud_fw_flow_logs_siem": bool(item.get("cloud_fw_flow_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_egress_nat_gateway_fqdn_firewall_auditor",
        "standards": ["AWS Well-Architected Security", "CIS Cloud Benchmarks", "NIST SP 800-53 SC-7"],
        "total_hubs": len(results),
        "critical_hubs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Multi-Cloud Egress NAT & Centralized Inspection VPC Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Cloud Hubs Audited:** {report['total_hubs']} ({report['critical_hubs']} critical)",
        "",
        "| Cloud Hub | Stack | Central Hub | FQDN/IPS | Symmetry | Static EIP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_hub']} | {r['cloud_fw_stack']} | "
            f"{'Yes' if r['central_inspection_no_igw_bypass'] else 'No'} | "
            f"{'Yes' if r['stateful_fqdn_ips_filtering'] else 'No'} | "
            f"{'Yes' if r['appliance_mode_symmetric_routing'] else 'No'} | "
            f"{'Yes' if r['static_egress_ip_governed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-nat-central-inspection-fw/audit")
async def api_audit_cloud_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_egress_central_fw(body.get("items"))


@router.post("/network/cloud-egress-nat-central-inspection-fw.md", response_class=PlainTextResponse)
async def md_audit_cloud_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_egress_central_fw(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
