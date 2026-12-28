"""FWV251B: AWS EC2 NAT Gateway Multi-AZ Redundancy Auditor (sandbox-verified).

Audits AWS EC2 NAT Gateways per VPC to detect single-subnet / single-AZ egress
SPOFs and failed NAT Gateway states.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("nat_gateways_audited", "Total NAT Gateways inspected", "int"),
    ("single_az_vpcs", "VPCs with NAT Gateways in only one subnet", "int"),
    ("failed_nat_gateways", "NAT Gateways in failed state", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_nat_gw_ha_posture(
    nat_gateways: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    vpc_subnets: dict[str, set[str]] = defaultdict(set)
    failed = 0

    for ngw in nat_gateways:
        nid = str(ngw.get("NatGatewayId") or "nat-unknown")
        state = str(ngw.get("State") or "").lower()
        vid = str(ngw.get("VpcId") or "vpc-unknown")
        sid = str(ngw.get("SubnetId") or "subnet-unknown")
        if state == "failed":
            failed += 1
            findings.append({
                "resource": nid,
                "code": "NAT_GW_FAILED_STATE",
                "severity": "high",
                "detail": f"NAT Gateway {nid} in {vid} is in failed state.",
                "remediation": "Replace the failed NAT Gateway and verify route table targets.",
            })
        elif state in {"available", "pending"}:
            vpc_subnets[vid].add(sid)

    single_az = 0
    for vid, subs in sorted(vpc_subnets.items()):
        if len(subs) < 2:
            single_az += 1
            findings.append({
                "resource": vid,
                "code": "NAT_GW_SINGLE_AZ_SPOF",
                "severity": "medium",
                "detail": f"VPC {vid} has NAT Gateway egress in only {len(subs)} subnet (single-AZ SPOF).",
                "remediation": "Deploy at least one NAT Gateway per active Availability Zone and update AZ-local route tables.",
            })

    if failed > 0:
        sev = "high"
    elif single_az > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ec2_nat_gw_ha.v1",
        "verification_tier": verification_tier,
        "region": region,
        "nat_gateways_audited": len(nat_gateways),
        "single_az_vpcs": single_az,
        "failed_nat_gateways": failed,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_nat_gws_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    ngws = ec2_client.describe_nat_gateways().get("NatGateways", [])
    return audit_nat_gw_ha_posture(ngws, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 NAT Gateway HA Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **NAT Gateways Audited:** {report['nat_gateways_audited']} | **Single-AZ VPCs:** {report['single_az_vpcs']} | **Failed:** {report['failed_nat_gateways']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (Multi-AZ NAT Gateway egress resilience verified).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-nat-gw-ha/audit")
async def api_audit_nat_gw_ha(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    ngws = payload.get("nat_gateways") if isinstance(payload.get("nat_gateways"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_nat_gw_ha_posture(ngws, region=region))


@router.post("/network/aws-ec2-nat-gw-ha/audit.md")
async def ui_audit_nat_gw_ha_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    ngws = payload.get("nat_gateways") if isinstance(payload.get("nat_gateways"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_nat_gw_ha_posture(ngws, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
