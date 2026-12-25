"""Enterprise Cloud PrivateLink / VPC-Endpoint & Storage-Exfil Policy Auditor.

Evaluates AWS PrivateLink / VPC Endpoints, Azure Private Link, and GCP Private
Service Connect for strict org-ID endpoint policies (blocking exfiltration to
external attacker buckets), disabled public access on PaaS data stores, private
DNS resolution, and SIEM endpoint access logging.
Aligned with NIST SP 800-53 SC-7, CIS Cloud Foundations, and CSA CCM.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PRIVATELINK = [
    ("cloud_vpc", "Cloud VPC/VNet private-endpoint perimeter name", "text"),
    ("endpoint_service", "Service (AWS VPC Endpoint S3/KMS, Azure Private Link, GCP PSC)", "text"),
    ("org_id_endpoint_policy_locked", "VPC endpoint policy enforces aws:ResourceOrgID / tenant-ID (blocks external exfil)", "bool"),
    ("paas_public_access_disabled", "PaaS storage, databases and key vaults disable public network endpoints", "bool"),
    ("private_dns_split_horizon_on", "Private DNS zones resolve PaaS FQDNs exclusively to RFC 1918 endpoint IPs", "bool"),
    ("endpoint_sg_least_privilege", "Interface-endpoint security groups restrict port 443 to authorized app subnets", "bool"),
    ("endpoint_access_logs_siem", "VPC endpoint policy denials and data-plane access logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cloud PrivateLink & storage-exfil policy findings", "text"),
]

_DEMO_PL = [
    {
        "cloud_vpc": "prod-aws-data-lake-vpce",
        "endpoint_service": "AWS PrivateLink S3/KMS/SecretsManager + OrgID Policy",
        "org_id_endpoint_policy_locked": True,
        "paas_public_access_disabled": True,
        "private_dns_split_horizon_on": True,
        "endpoint_sg_least_privilege": True,
        "endpoint_access_logs_siem": True,
    },
    {
        "cloud_vpc": "open-vpce-wildcard-exfil-risk",
        "endpoint_service": "Default Full-Access S3 Gateway Endpoint + Public PaaS DB",
        "org_id_endpoint_policy_locked": False,
        "paas_public_access_disabled": False,
        "private_dns_split_horizon_on": False,
        "endpoint_sg_least_privilege": False,
        "endpoint_access_logs_siem": False,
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


def audit_cloud_privatelink_exfil(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PL
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("org_id_endpoint_policy_locked", False):
            risk += 30
            notes.append("VPC endpoint allows wildcard Resource=* (compromised pod can exfil to attacker S3/Blob)")
        if not item.get("paas_public_access_disabled", False):
            risk += 25
            notes.append("PaaS storage/DB still exposes public internet endpoint alongside PrivateLink")
        if not item.get("private_dns_split_horizon_on", False):
            risk += 15
            notes.append("Missing private DNS resolution sends PaaS traffic out over public NAT/internet")
        if not item.get("endpoint_sg_least_privilege", False):
            risk += 15
            notes.append("Interface endpoint security groups permit overly broad 0.0.0.0/0 or entire-VPC access")
        if not item.get("endpoint_access_logs_siem", False):
            risk += 15
            notes.append("PrivateLink access and policy-denial logs not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_vpc": str(item.get("cloud_vpc", "unknown")),
            "endpoint_service": str(item.get("endpoint_service", "unknown")),
            "org_id_endpoint_policy_locked": bool(item.get("org_id_endpoint_policy_locked", False)),
            "paas_public_access_disabled": bool(item.get("paas_public_access_disabled", False)),
            "private_dns_split_horizon_on": bool(item.get("private_dns_split_horizon_on", False)),
            "endpoint_sg_least_privilege": bool(item.get("endpoint_sg_least_privilege", False)),
            "endpoint_access_logs_siem": bool(item.get("endpoint_access_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_privatelink_vpc_endpoint_policy_exfil_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CIS Cloud Foundations", "CSA CCM v4"],
        "total_vpcs": len(results),
        "critical_vpcs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Cloud PrivateLink / VPC-Endpoint & Storage-Exfil Policy Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VPCs Audited:** {report['total_vpcs']} ({report['critical_vpcs']} critical)",
        "",
        "| Cloud VPC | Endpoint Service | OrgID Lock | No Public PaaS | Private DNS | SG Locked | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_vpc']} | {r['endpoint_service']} | "
            f"{'Yes' if r['org_id_endpoint_policy_locked'] else 'No'} | "
            f"{'Yes' if r['paas_public_access_disabled'] else 'No'} | "
            f"{'Yes' if r['private_dns_split_horizon_on'] else 'No'} | "
            f"{'Yes' if r['endpoint_sg_least_privilege'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-privatelink-endpoint-exfil/audit")
async def api_audit_privatelink(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_privatelink_exfil(body.get("items"))


@router.post("/network/cloud-privatelink-endpoint-exfil.md", response_class=PlainTextResponse)
async def md_audit_privatelink(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_privatelink_exfil(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
