"""Enterprise Multi-Cloud Egress NAT Gateway & FQDN Firewall VPC-Exfil Auditor.

Evaluates AWS/Azure/GCP workload VPC/VNet egress tiers for centralized stateful
FQDN/SNI inspection firewalling (zero unfiltered direct IGW/NAT bypass), strict
allowlisted egress FQDNs blocking C2/storage exfiltration, VPC Flow Logs + TLS/
DNS firewall telemetry into SIEM, PrivateLink/Private Service Connect for cloud
APIs, and SIEM cloud-egress-block alerting.
Aligned with CIS AWS/Azure/GCP Networking Foundations & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CLOUD_EGRESS = [
    ("cloud_egress_vpc", "Enterprise AWS / Azure / GCP workload VPC or VNet egress tier", "text"),
    ("cloud_fw_stack", "Cloud Egress Stack (AWS Network Firewall, Azure Firewall Premium, Cloud NGFW / VM-Series)", "text"),
    ("central_stateful_fqdn_egress", "100% of workload internet egress routed through stateful FQDN/SNI inspection firewall", "bool"),
    ("strict_fqdn_allowlist_no_any", "Production subnets enforce explicit FQDN egress allowlists (zero 0.0.0.0/0 allow-any)", "bool"),
    ("privatelink_psc_cloud_apis", "Cloud storage, KMS & registry APIs traverse PrivateLink / PSC instead of public IGW", "bool"),
    ("vpc_flow_tls_dns_logs_siem", "VPC/VNet Flow Logs, TLS SNI logs & egress firewall drops stream continuously to SIEM", "bool"),
    ("egress_block_exfil_siem_alert", "Blocked prod-subnet egress attempts & anomalous bytes-out spikes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multi-cloud egress NAT gateway & FQDN firewall exfil findings", "text"),
]

_DEMO_CLOUD_EGRESS = [
    {
        "cloud_egress_vpc": "prod-aws-tgw-egress-inspection-vpc",
        "cloud_fw_stack": "AWS TGW + VM-Series/AWS Network Firewall (FQDN Allowlist + PrivateLink + Flow Logs)",
        "central_stateful_fqdn_egress": True,
        "strict_fqdn_allowlist_no_any": True,
        "privatelink_psc_cloud_apis": True,
        "vpc_flow_tls_dns_logs_siem": True,
        "egress_block_exfil_siem_alert": True,
    },
    {
        "cloud_egress_vpc": "legacy-direct-natgw-open-egress-vpc",
        "cloud_fw_stack": "Direct NAT Gateway + 0.0.0.0/0 SG Egress (No FQDN Filter / No PrivateLink / No Flow Logs)",
        "central_stateful_fqdn_egress": False,
        "strict_fqdn_allowlist_no_any": False,
        "privatelink_psc_cloud_apis": False,
        "vpc_flow_tls_dns_logs_siem": False,
        "egress_block_exfil_siem_alert": False,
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


def audit_cloud_egress_fqdn_fw_nat_exfil(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CLOUD_EGRESS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("central_stateful_fqdn_egress", False):
            risk += 30
            notes.append("Unfiltered direct NAT/IGW bypass lets compromised cloud workloads connect straight to C2 servers")
        if not item.get("strict_fqdn_allowlist_no_any", False):
            risk += 25
            notes.append("Allow-any egress security groups enable instant curl/rclone exfiltration of database dumps")
        if not item.get("privatelink_psc_cloud_apis", False):
            risk += 20
            notes.append("Routing cloud-storage APIs over public internet allows exfiltration to attacker-owned cloud buckets")
        if not item.get("vpc_flow_tls_dns_logs_siem", False):
            risk += 15
            notes.append("Missing VPC Flow Logs & SNI firewall logs leave cloud-breach egress uninvestigable")
        if not item.get("egress_block_exfil_siem_alert", False):
            risk += 10
            notes.append("Production-subnet egress blocks and outbound volume spikes not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_egress_vpc": str(item.get("cloud_egress_vpc", "unknown")),
            "cloud_fw_stack": str(item.get("cloud_fw_stack", "unknown")),
            "central_stateful_fqdn_egress": bool(item.get("central_stateful_fqdn_egress", False)),
            "strict_fqdn_allowlist_no_any": bool(item.get("strict_fqdn_allowlist_no_any", False)),
            "privatelink_psc_cloud_apis": bool(item.get("privatelink_psc_cloud_apis", False)),
            "vpc_flow_tls_dns_logs_siem": bool(item.get("vpc_flow_tls_dns_logs_siem", False)),
            "egress_block_exfil_siem_alert": bool(item.get("egress_block_exfil_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_egress_nat_gateway_fqdn_firewall_vpc_exfil_auditor",
        "standards": ["CIS Cloud Networking Foundations", "NIST SP 800-53 SC-7"],
        "total_vpcs": len(results),
        "critical_vpcs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Multi-Cloud Egress NAT Gateway & FQDN Firewall Exfiltration Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Cloud VPCs Audited:** {report['total_vpcs']} ({report['critical_vpcs']} critical)",
        "",
        "| Cloud VPC | Stack | Central FW | FQDN List | PrivateLink | Flow Logs | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_egress_vpc']} | {r['cloud_fw_stack']} | "
            f"{'Yes' if r['central_stateful_fqdn_egress'] else 'No'} | "
            f"{'Yes' if r['strict_fqdn_allowlist_no_any'] else 'No'} | "
            f"{'Yes' if r['privatelink_psc_cloud_apis'] else 'No'} | "
            f"{'Yes' if r['vpc_flow_tls_dns_logs_siem'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-fqdn-fw-nat-exfil-sec/audit")
async def api_audit_cloud_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_egress_fqdn_fw_nat_exfil(body.get("items"))


@router.post("/network/cloud-egress-fqdn-fw-nat-exfil-sec.md", response_class=PlainTextResponse)
async def md_audit_cloud_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_egress_fqdn_fw_nat_exfil(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
