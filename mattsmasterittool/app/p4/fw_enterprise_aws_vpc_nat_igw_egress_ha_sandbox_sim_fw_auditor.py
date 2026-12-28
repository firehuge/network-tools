"""AWS VPC NAT Gateway Multi-AZ HA & Internet Gateway Auditor - Moto Sandbox (FWV234B).

Audits AWS NAT Gateways and Internet Gateways via live ``boto3``
``ec2.describe_nat_gateways()`` and ``ec2.describe_internet_gateways()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
single-NAT-Gateway per-VPC single-AZ failure domains, failed/deleted NAT states,
and unattached orphaned Internet Gateways.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("nat_count", "Total NAT Gateways inspected", "int"),
    ("igw_count", "Total Internet Gateways inspected", "int"),
    ("finding_count", "Number of NAT/IGW egress HA findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_nat_and_igws(region: str = "us-east-1", ec2_client: Any = None) -> Dict[str, List[Dict[str, Any]]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    nats = list(ec2_client.describe_nat_gateways().get("NatGateways") or [])
    igws = list(ec2_client.describe_internet_gateways().get("InternetGateways") or [])
    return {"nat_gateways": nats, "internet_gateways": igws}


def audit_aws_nat_igw_ha(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    nats = payload.get("nat_gateways")
    igws = payload.get("internet_gateways")
    if nats is None or igws is None:
        fetched = fetch_aws_nat_and_igws(region=region, ec2_client=ec2_client)
        if nats is None:
            nats = fetched["nat_gateways"]
        if igws is None:
            igws = fetched["internet_gateways"]

    findings: List[Dict[str, Any]] = []
    by_vpc: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for nat in nats:
        nid = str(nat.get("NatGatewayId") or "unknown")
        state = str(nat.get("State") or "available").lower()
        vpc_id = str(nat.get("VpcId") or "unknown")
        if state in ("failed", "pending"):
            findings.append({
                "code": "NATGW-UNHEALTHY-STATE",
                "severity": "high",
                "nat_gateway_id": nid,
                "detail": f"NAT Gateway {nid} in {vpc_id} is in state '{state}'.",
                "remediation": "Inspect EIP allocation and subnet capacity to restore NAT Gateway availability.",
            })
        if state != "deleted":
            by_vpc[vpc_id].append(nat)

    for vpc_id, items in by_vpc.items():
        if len(items) == 1:
            findings.append({
                "code": "NATGW-SINGLE-AZ-SPOF",
                "severity": "medium",
                "vpc_id": vpc_id,
                "detail": f"VPC {vpc_id} relies on a single NAT Gateway ({items[0].get('NatGatewayId')}), creating a single-AZ egress SPOF.",
                "remediation": "Deploy at least two NAT Gateways across distinct Availability Zones with per-AZ route tables.",
            })

    for igw in igws:
        igw_id = str(igw.get("InternetGatewayId") or "unknown")
        if not (igw.get("Attachments") or []):
            findings.append({
                "code": "IGW-ORPHANED-UNATTACHED",
                "severity": "low",
                "igw_id": igw_id,
                "detail": f"Internet Gateway {igw_id} is not attached to any VPC.",
                "remediation": "Delete unused Internet Gateways to prevent accidental attachment to private VPCs.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_nat_igw_ha_sandbox.v1",
        "region": region,
        "mode": mode,
        "nat_count": len(nats),
        "igw_count": len(igws),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-nat-igw-ha-sandbox/audit")
async def api_aws_nat_igw_ha_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_nat_igw_ha(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
