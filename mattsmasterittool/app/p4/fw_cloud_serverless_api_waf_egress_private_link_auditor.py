"""Cloud PrivateLink, Private Endpoints & VPC Service Controls Exfil Auditor.

Evaluates cloud data perimeters for AWS PrivateLink, Azure Private Endpoints,
and GCP VPC Service Controls, verifying org-tenant endpoint policy locks,
blocked public PaaS storage egress, private DNS overrides, and cross-tenant
data-exfiltration alerts.
Aligned with NIST SP 800-53 SC-7, AWS Data Perimeter, and FedRAMP High.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PRIV_LINK = [
    ("perimeter_name", "Cloud VPC/VNet data perimeter name", "text"),
    ("cloud_provider", "Provider (AWS PrivateLink, Azure Private Link, GCP VPC-SC)", "text"),
    ("paas_private_endpoints_only", "Storage/DB/AI PaaS accessed strictly via PrivateLink/Private Endpoint", "bool"),
    ("org_tenant_endpoint_policy", "Endpoint policies restrict targets to org-owned account/tenant IDs", "bool"),
    ("public_paas_egress_blocked", "Firewall/SCP blocks egress to external/personal S3, Blob or GCS buckets", "bool"),
    ("private_dns_override_active", "Private DNS zones override PaaS FQDNs to private endpoint IPs", "bool"),
    ("cross_tenant_exfil_alerts", "Cross-tenant endpoint policy denials trigger immediate SIEM alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PrivateLink / VPC Service Controls findings", "text"),
]

_DEMO_PRIV_LINK = [
    {
        "perimeter_name": "aws-prod-data-perimeter-privatelink",
        "cloud_provider": "AWS PrivateLink + S3 Gateway Policy",
        "paas_private_endpoints_only": True,
        "org_tenant_endpoint_policy": True,
        "public_paas_egress_blocked": True,
        "private_dns_override_active": True,
        "cross_tenant_exfil_alerts": True,
    },
    {
        "perimeter_name": "azure-analytics-public-blob-egress",
        "cloud_provider": "Azure Public PaaS Endpoints",
        "paas_private_endpoints_only": False,
        "org_tenant_endpoint_policy": False,
        "public_paas_egress_blocked": False,
        "private_dns_override_active": False,
        "cross_tenant_exfil_alerts": False,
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


def audit_cloud_privatelink_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PRIV_LINK
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("paas_private_endpoints_only", False):
            risk += 25
            notes.append("Cloud storage/DB PaaS services traverse public internet endpoints")
        if not item.get("org_tenant_endpoint_policy", False):
            risk += 25
            notes.append("VPC endpoint policies allow access to arbitrary external tenant buckets")
        if not item.get("public_paas_egress_blocked", False):
            risk += 20
            notes.append("Egress to external/personal S3, Blob or GCS buckets is not blocked")
        if not item.get("private_dns_override_active", False):
            risk += 15
            notes.append("Private DNS zones do not override PaaS FQDNs to private IPs")
        if not item.get("cross_tenant_exfil_alerts", False):
            risk += 15
            notes.append("Cross-tenant VPC-SC/endpoint denials not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "perimeter_name": str(item.get("perimeter_name", "unknown")),
            "cloud_provider": str(item.get("cloud_provider", "unknown")),
            "paas_private_endpoints_only": bool(item.get("paas_private_endpoints_only", False)),
            "org_tenant_endpoint_policy": bool(item.get("org_tenant_endpoint_policy", False)),
            "public_paas_egress_blocked": bool(item.get("public_paas_egress_blocked", False)),
            "private_dns_override_active": bool(item.get("private_dns_override_active", False)),
            "cross_tenant_exfil_alerts": bool(item.get("cross_tenant_exfil_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_serverless_api_waf_egress_private_link_auditor",
        "standards": ["NIST SP 800-53 SC-7", "AWS Data Perimeter", "FedRAMP High"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud PrivateLink, Private Endpoints & VPC Service Controls Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| Perimeter | Provider | PrivLink Only | Org Lock | Block Pub PaaS | Priv DNS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['perimeter_name']} | {r['cloud_provider']} | "
            f"{'Yes' if r['paas_private_endpoints_only'] else 'No'} | "
            f"{'Yes' if r['org_tenant_endpoint_policy'] else 'No'} | "
            f"{'Yes' if r['public_paas_egress_blocked'] else 'No'} | "
            f"{'Yes' if r['private_dns_override_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-privatelink-vpc-service-controls/audit")
async def api_audit_priv_link(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_privatelink_perimeter(body.get("items"))


@router.post("/network/cloud-privatelink-vpc-service-controls.md", response_class=PlainTextResponse)
async def md_audit_priv_link(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_privatelink_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
