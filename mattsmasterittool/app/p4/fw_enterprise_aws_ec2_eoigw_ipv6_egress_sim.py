"""FWV252B: AWS EC2 Egress-Only Internet Gateway (IPv6) Hygiene Auditor (sandbox-verified).

Audits AWS EC2 IPv6 Egress-Only Internet Gateways (``eigw-*``) for orphaned /
detached gateways and missing governance tags.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("eoigws_audited", "Total Egress-Only Internet Gateways inspected", "int"),
    ("detached_eoigws", "Orphaned or detached Egress-Only Internet Gateways", "int"),
    ("untagged_eoigws", "Egress-Only Internet Gateways missing governance tags", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_eoigw_posture(
    eoigws: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    detached = 0
    untagged = 0

    for gw in eoigws:
        gid = str(gw.get("EgressOnlyInternetGatewayId") or "eigw-unknown")
        atts = gw.get("Attachments") if isinstance(gw.get("Attachments"), list) else []
        attached = any(isinstance(a, dict) and str(a.get("State") or "").lower() == "attached" for a in atts)
        if not attached:
            detached += 1
            findings.append({
                "resource": gid,
                "code": "EOIGW_DETACHED_ORPHAN",
                "severity": "medium",
                "detail": f"IPv6 Egress-Only Internet Gateway {gid} has no attached VPC.",
                "remediation": "Delete unused Egress-Only Internet Gateways or reattach to the target IPv6 VPC.",
            })
        tags = gw.get("Tags") if isinstance(gw.get("Tags"), list) else []
        if not tags:
            untagged += 1
            findings.append({
                "resource": gid,
                "code": "EOIGW_MISSING_TAGS",
                "severity": "low",
                "detail": f"IPv6 Egress-Only Internet Gateway {gid} has no owner/environment governance tags.",
                "remediation": "Apply standard Owner, Environment, and CostCenter tags to all IPv6 egress gateways.",
            })

    if detached > 0:
        sev = "medium"
    elif untagged > 0:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ec2_eoigw_ipv6_egress.v1",
        "verification_tier": verification_tier,
        "region": region,
        "eoigws_audited": len(eoigws),
        "detached_eoigws": detached,
        "untagged_eoigws": untagged,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_eoigws_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    gws = ec2_client.describe_egress_only_internet_gateways().get("EgressOnlyInternetGateways", [])
    return audit_eoigw_posture(gws, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 IPv6 Egress-Only IGW Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **EOIGWs Audited:** {report['eoigws_audited']} | **Detached:** {report['detached_eoigws']} | **Untagged:** {report['untagged_eoigws']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (all IPv6 Egress-Only IGWs attached and tagged).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-eoigw-ipv6-egress/audit")
async def api_audit_eoigw(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    gws = payload.get("eoigws") if isinstance(payload.get("eoigws"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_eoigw_posture(gws, region=region))


@router.post("/network/aws-ec2-eoigw-ipv6-egress/audit.md")
async def ui_audit_eoigw_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    gws = payload.get("eoigws") if isinstance(payload.get("eoigws"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_eoigw_posture(gws, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
