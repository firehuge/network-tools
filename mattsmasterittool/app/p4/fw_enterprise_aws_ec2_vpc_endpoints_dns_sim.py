"""AWS EC2 VPC Interface Endpoint PrivateDNS & Security Group Auditor (sandbox Moto).

Audits VPC endpoints via ec2.describe_vpc_endpoints for Interface endpoints lacking
PrivateDnsEnabled, missing dedicated Security Group attachments, single-subnet HA gaps,
or non-available endpoint states.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vpc_endpoint_id", "EC2 VPC Endpoint ID", "text"),
    ("service_name", "Target AWS or PrivateLink service name", "text"),
    ("endpoint_type", "VPC Endpoint type (Interface, Gateway, GatewayLoadBalancer)", "text"),
    ("state", "Current VPC Endpoint state", "text"),
    ("private_dns_enabled", "Whether PrivateDnsEnabled is true on Interface endpoint", "bool"),
    ("subnet_count", "Number of attached subnets", "int"),
    ("security_group_count", "Number of attached security groups", "int"),
    ("risk_level", "Overall VPC endpoint posture risk level", "enum"),
    ("findings", "List of VPC endpoint DNS and SG findings", "list"),
]


def evaluate_vpc_endpoints_dns(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for ep in endpoints:
        eid = str(ep.get("VpcEndpointId") or "")
        svc = str(ep.get("ServiceName") or "")
        etype = str(ep.get("VpcEndpointType") or "")
        state = str(ep.get("State") or "").lower()
        priv_dns = bool(ep.get("PrivateDnsEnabled", False))
        subnets = list(ep.get("SubnetIds") or [])
        groups = list(ep.get("Groups") or [])
        findings: list[str] = []

        if state and state != "available":
            findings.append(f"VPC endpoint is in non-healthy state '{state}'")
        if etype == "Interface":
            if not priv_dns:
                findings.append("Interface VPC endpoint has PrivateDnsEnabled=False (SDK traffic may bypass PrivateLink)")
            if len(groups) == 0:
                findings.append("Interface VPC endpoint has no explicit Security Group attached")
            elif any(str(g.get("GroupName") or "") == "default" for g in groups if isinstance(g, dict)):
                findings.append("Interface VPC endpoint uses the VPC default Security Group")
            if len(subnets) < 2:
                findings.append(f"Interface VPC endpoint spans only {len(subnets)} subnet(s) (no multi-AZ HA)")

        if etype == "Interface" and (not priv_dns or len(groups) == 0):
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "vpc_endpoint_id": eid,
                "service_name": svc,
                "endpoint_type": etype,
                "state": state,
                "private_dns_enabled": priv_dns,
                "subnet_count": len(subnets),
                "security_group_count": len(groups),
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_ec2_vpc_endpoints_dns_sim",
        "mode": "sandbox",
        "endpoint_count": len(rows),
        "missing_private_dns_count": sum(1 for r in rows if r["endpoint_type"] == "Interface" and not r["private_dns_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ec2_vpc_endpoints_dns(ec2_client: Any) -> dict[str, Any]:
    eps = list(ec2_client.describe_vpc_endpoints().get("VpcEndpoints") or [])
    return evaluate_vpc_endpoints_dns(eps)


@router.post("/api/v1/network/aws-ec2-vpce-dns/audit")
async def api_aws_ec2_vpce_dns_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    eps = payload.get("vpc_endpoints")
    if isinstance(eps, list):
        return JSONResponse(evaluate_vpc_endpoints_dns(eps))
    return JSONResponse(evaluate_vpc_endpoints_dns([]))


@router.get("/network/aws-ec2-vpce-dns/export.md")
async def ui_aws_ec2_vpce_dns_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS EC2 VPC Interface Endpoint PrivateDNS & SG Auditor (sandbox)\n\n"
        "Audits Interface VPC endpoints for PrivateDnsEnabled, explicit Security Groups, and multi-AZ HA.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
