"""Enterprise Cloud PrivateLink / Private Endpoint Policy & Data-Perimeter Auditor.

Evaluates AWS PrivateLink, Azure Private Link & GCP Private Service Connect
for 100% private PaaS/storage/DB traversal (zero public-internet S3/Blob/SQL
paths), strict OrgID/tenant data-perimeter endpoint policies blocking exfil
to external attacker buckets, private DNS zone override, consumer allowlists,
and SIEM endpoint-policy-deny alerting.
Aligned with AWS Data Perimeter, Azure Private Link Baseline & NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PRIVATELINK = [
    ("cloud_endpoint_enclave", "Enterprise cloud PrivateLink / Private Endpoint VPC or VNet enclave", "text"),
    ("cloud_endpoint_stack", "Cloud Stack (AWS PrivateLink, Azure Private Link, GCP Private Service Connect)", "text"),
    ("paas_storage_private_only", "100% of S3/Blob/DB/KeyVault traffic traverses PrivateLink (public network access disabled)", "bool"),
    ("orgid_data_perimeter_policy", "VPC/VNet endpoint policies enforce PrincipalOrgID/ResourceOrgID blocking external-bucket exfil", "bool"),
    ("private_dns_override_verified", "Private Hosted Zones / Private DNS override resolves service FQDNs to private RFC1918 IPs", "bool"),
    ("cross_account_consumers_locked", "Manual acceptance & strict IAM allowlist block unauthorized cross-account PrivateLink consumers", "bool"),
    ("endpoint_policy_denies_siem", "VPC endpoint policy denies and external-org bucket access attempts stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cloud PrivateLink & data-perimeter endpoint policy findings", "text"),
]

_DEMO_PRIVATELINK = [
    {
        "cloud_endpoint_enclave": "aws-prod-privatelink-orgid-perimeter",
        "cloud_endpoint_stack": "AWS PrivateLink + OrgID Data Perimeter + Private DNS + Manual Consumer Accept",
        "paas_storage_private_only": True,
        "orgid_data_perimeter_policy": True,
        "private_dns_override_verified": True,
        "cross_account_consumers_locked": True,
        "endpoint_policy_denies_siem": True,
    },
    {
        "cloud_endpoint_enclave": "legacy-vpc-open-s3-endpoint-no-orgid",
        "cloud_endpoint_stack": "Default Allow-All S3/Blob Endpoint (No OrgID Policy / Public Storage Enabled)",
        "paas_storage_private_only": False,
        "orgid_data_perimeter_policy": False,
        "private_dns_override_verified": False,
        "cross_account_consumers_locked": False,
        "endpoint_policy_denies_siem": False,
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


def audit_cloud_privatelink_endpoint_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PRIVATELINK
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("orgid_data_perimeter_policy", False):
            risk += 30
            notes.append("Allow-all VPC endpoint policy lets compromised workloads exfiltrate data to attacker-owned S3/Blob accounts")
        if not item.get("paas_storage_private_only", False):
            risk += 25
            notes.append("Public internet endpoints still enabled on cloud storage/DBs bypassing PrivateLink controls")
        if not item.get("cross_account_consumers_locked", False):
            risk += 20
            notes.append("Auto-accept or wildcard PrivateLink service permissions allow unauthorized external account peering")
        if not item.get("private_dns_override_verified", False):
            risk += 15
            notes.append("Missing Private DNS override causes SDKs to fall back to public cloud IPs over NAT Gateway")
        if not item.get("endpoint_policy_denies_siem", False):
            risk += 10
            notes.append("PrivateLink policy denies and external-org exfil attempts not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_endpoint_enclave": str(item.get("cloud_endpoint_enclave", "unknown")),
            "cloud_endpoint_stack": str(item.get("cloud_endpoint_stack", "unknown")),
            "paas_storage_private_only": bool(item.get("paas_storage_private_only", False)),
            "orgid_data_perimeter_policy": bool(item.get("orgid_data_perimeter_policy", False)),
            "private_dns_override_verified": bool(item.get("private_dns_override_verified", False)),
            "cross_account_consumers_locked": bool(item.get("cross_account_consumers_locked", False)),
            "endpoint_policy_denies_siem": bool(item.get("endpoint_policy_denies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_serverless_privatelink_vpc_endpoint_policy_auditor",
        "standards": ["AWS Data Perimeter", "Azure Private Link Baseline", "NIST SP 800-53 SC-7"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Cloud PrivateLink / Private Endpoint Policy & Data-Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Cloud Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Cloud Enclave | Stack | Private-Only | OrgID Policy | Priv DNS | Consumer Lock | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_endpoint_enclave']} | {r['cloud_endpoint_stack']} | "
            f"{'Yes' if r['paas_storage_private_only'] else 'No'} | "
            f"{'Yes' if r['orgid_data_perimeter_policy'] else 'No'} | "
            f"{'Yes' if r['private_dns_override_verified'] else 'No'} | "
            f"{'Yes' if r['cross_account_consumers_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-privatelink-endpoint-perimeter/audit")
async def api_audit_cloud_privatelink(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_privatelink_endpoint_perimeter(body.get("items"))


@router.post("/network/cloud-privatelink-endpoint-perimeter.md", response_class=PlainTextResponse)
async def md_audit_cloud_privatelink(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_privatelink_endpoint_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
