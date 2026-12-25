"""Serverless (Lambda/Functions/Cloud Run) VPC Connector & Egress Firewall Auditor.

Evaluates serverless workloads for VPC-attached egress through NAT/FQDN firewall,
zero unauthenticated public function URLs, private endpoint bindings for DB/KMS,
outbound DNS inspection, and per-function least-privilege security groups.
Aligned with CIS Cloud Benchmarks, NIST SP 800-53 SC-7, and OWASP Serverless Top 10.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SERVERLESS_NET = [
    ("function_group", "Serverless function or app group name", "text"),
    ("cloud_provider", "Cloud platform (AWS Lambda, Azure Functions, Cloud Run)", "text"),
    ("vpc_egress_firewalled", "Egress attached to VPC and inspected by NAT/FQDN firewall", "bool"),
    ("public_unauth_urls", "Count of unauthenticated public function URLs", "int"),
    ("private_service_endpoints", "Uses PrivateLink/Private Endpoints for DB, KMS & secrets", "bool"),
    ("dns_egress_logged", "Outbound DNS queries logged and filtered by Protective DNS", "bool"),
    ("dedicated_least_priv_sg", "Dedicated least-privilege security group per function tier", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified serverless network findings", "text"),
]

_DEMO_FUNCTIONS = [
    {
        "function_group": "billing-settlement-lambdas",
        "cloud_provider": "AWS Lambda",
        "vpc_egress_firewalled": True,
        "public_unauth_urls": 0,
        "private_service_endpoints": True,
        "dns_egress_logged": True,
        "dedicated_least_priv_sg": True,
    },
    {
        "function_group": "legacy-webhook-functions",
        "cloud_provider": "Azure Functions",
        "vpc_egress_firewalled": False,
        "public_unauth_urls": 3,
        "private_service_endpoints": False,
        "dns_egress_logged": False,
        "dedicated_least_priv_sg": False,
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


def audit_serverless_vpc_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FUNCTIONS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("vpc_egress_firewalled", False):
            risk += 25
            notes.append("Serverless egress bypasses VPC NAT/FQDN firewall")
        pub = int(item.get("public_unauth_urls", 0))
        if pub > 0:
            risk += 30
            notes.append(f"{pub} unauthenticated public function URLs exposed")
        if not item.get("private_service_endpoints", False):
            risk += 20
            notes.append("DB/KMS/secrets accessed over public cloud endpoints instead of PrivateLink")
        if not item.get("dns_egress_logged", False):
            risk += 15
            notes.append("Outbound serverless DNS queries not logged or filtered")
        if not item.get("dedicated_least_priv_sg", False):
            risk += 10
            notes.append("Shared default security group across serverless tiers")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "function_group": str(item.get("function_group", "unknown")),
            "cloud_provider": str(item.get("cloud_provider", "unknown")),
            "vpc_egress_firewalled": bool(item.get("vpc_egress_firewalled", False)),
            "public_unauth_urls": pub,
            "private_service_endpoints": bool(item.get("private_service_endpoints", False)),
            "dns_egress_logged": bool(item.get("dns_egress_logged", False)),
            "dedicated_least_priv_sg": bool(item.get("dedicated_least_priv_sg", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_serverless_vpc_connector_egress_auditor",
        "standards": ["CIS Cloud Benchmarks", "NIST SP 800-53 SC-7", "OWASP Serverless Top 10"],
        "total_groups": len(results),
        "critical_groups": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Serverless VPC Connector & Egress Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Function Groups Audited:** {report['total_groups']} ({report['critical_groups']} critical)",
        "",
        "| Function Group | Cloud | VPC Egress | Public URLs | PrivateLink | DNS Logged | Grade | Findings |",
        "| --- | --- | :---: | ---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['function_group']} | {r['cloud_provider']} | "
            f"{'Yes' if r['vpc_egress_firewalled'] else 'No'} | {r['public_unauth_urls']} | "
            f"{'Yes' if r['private_service_endpoints'] else 'No'} | "
            f"{'Yes' if r['dns_egress_logged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/serverless-vpc-egress/audit")
async def api_audit_serverless_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_serverless_vpc_egress(body.get("items"))


@router.post("/network/serverless-vpc-egress.md", response_class=PlainTextResponse)
async def md_audit_serverless_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_serverless_vpc_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
