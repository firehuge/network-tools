"""Moto sandbox AWS EC2 Transit Gateway VPC attachment ApplianceMode and multi-AZ HA auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("attachment_id", "Transit Gateway VPC attachment ID", "text"),
    ("transit_gateway_id", "Transit Gateway ID", "text"),
    ("vpc_id", "Attached VPC ID", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("subnet_count", "Number of attached AZ subnets", "int"),
    ("dns_support", "DNS support option", "text"),
    ("appliance_mode_support", "Stateful firewall ApplianceMode option", "text"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_ec2_tgw_attachments(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    atts = client.describe_transit_gateway_vpc_attachments().get("TransitGatewayVpcAttachments") or []
    rows: list[dict[str, Any]] = []
    for att in atts:
        att_id = str(att.get("TransitGatewayAttachmentId", ""))
        tgw_id = str(att.get("TransitGatewayId", ""))
        vpc_id = str(att.get("VpcId", ""))
        subnets = att.get("SubnetIds") or []
        opts = att.get("Options") or {}
        dns_sup = str(opts.get("DnsSupport", "disable"))
        app_mode = str(opts.get("ApplianceModeSupport", "disable"))
        findings: list[str] = []
        if len(subnets) < 2:
            findings.append(f"TGW VPC attachment spans only {len(subnets)} subnet/AZ (single-AZ failure risk)")
        if app_mode != "enable":
            findings.append("ApplianceModeSupport is disabled; stateful firewall inspection VPCs risk asymmetric routing")
        if dns_sup != "enable":
            findings.append("DnsSupport is disabled on TGW VPC attachment")
        if len(subnets) < 2 and app_mode != "enable":
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "attachment_id": att_id,
            "transit_gateway_id": tgw_id,
            "vpc_id": vpc_id,
            "verification_tier": "sandbox",
            "subnet_count": len(subnets),
            "dns_support": dns_sup,
            "appliance_mode_support": app_mode,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_ec2_tgw_attachment_sim",
        "verification_tier": "sandbox",
        "total_attachments": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-ec2-tgw-attachment-sim/audit")
async def api_audit_aws_ec2_tgw_attachments(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_ec2_tgw_attachments(region=region)


def register(app, T=None):
    app.include_router(router)
