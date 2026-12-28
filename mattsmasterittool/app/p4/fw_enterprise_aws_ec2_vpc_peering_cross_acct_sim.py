"""FWV250B: AWS EC2 VPC Peering Cross-Account & Pending Acceptance Auditor (sandbox-verified).

Audits AWS EC2 VPC Peering Connections for cross-account peers
(``RequesterVpcInfo.OwnerId != AccepterVpcInfo.OwnerId``) and pending/unreviewed
peering states.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("peerings_audited", "Total VPC peering connections inspected", "int"),
    ("cross_account_peerings", "VPC peerings spanning different AWS accounts", "int"),
    ("pending_peerings", "VPC peerings in pending-acceptance state", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_vpc_peering_posture(
    peerings: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    cross_acct = 0
    pending = 0

    for pcx in peerings:
        pid = str(pcx.get("VpcPeeringConnectionId") or "pcx-unknown")
        req_owner = str((pcx.get("RequesterVpcInfo") or {}).get("OwnerId") or "")
        acc_owner = str((pcx.get("AccepterVpcInfo") or {}).get("OwnerId") or "")
        status_code = str((pcx.get("Status") or {}).get("Code") or "").lower()

        if req_owner and acc_owner and req_owner != acc_owner:
            cross_acct += 1
            findings.append({
                "resource": pid,
                "code": "VPC_PEERING_CROSS_ACCOUNT",
                "severity": "high",
                "detail": f"VPC peering {pid} links distinct AWS accounts ({req_owner} <-> {acc_owner}).",
                "remediation": "Verify cross-account peering authorization and scope route tables to least-privilege subnets.",
            })
        if status_code == "pending-acceptance":
            pending += 1
            findings.append({
                "resource": pid,
                "code": "VPC_PEERING_PENDING_ACCEPTANCE",
                "severity": "medium",
                "detail": f"VPC peering {pid} is in pending-acceptance state.",
                "remediation": "Accept authorized peering connections or reject/delete stale requests.",
            })

    if cross_acct > 0:
        sev = "high"
    elif pending > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ec2_vpc_peering_cross_acct.v1",
        "verification_tier": verification_tier,
        "region": region,
        "peerings_audited": len(peerings),
        "cross_account_peerings": cross_acct,
        "pending_peerings": pending,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_vpc_peerings_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    peers = ec2_client.describe_vpc_peering_connections().get("VpcPeeringConnections", [])
    return audit_vpc_peering_posture(peers, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 VPC Peering Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Peerings Audited:** {report['peerings_audited']} | **Cross-Account:** {report['cross_account_peerings']} | **Pending:** {report['pending_peerings']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean VPC peering posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-vpc-peering-cross-acct/audit")
async def api_audit_vpc_peering(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    peers = payload.get("vpc_peering_connections") if isinstance(payload.get("vpc_peering_connections"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_vpc_peering_posture(peers, region=region))


@router.post("/network/aws-ec2-vpc-peering-cross-acct/audit.md")
async def ui_audit_vpc_peering_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    peers = payload.get("vpc_peering_connections") if isinstance(payload.get("vpc_peering_connections"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_vpc_peering_posture(peers, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
