"""AWS VPC Route Table IGW Exposure & Blackhole Auditor - Moto Sandbox (FWV233B).

Audits AWS VPC Route Tables via live ``boto3`` ``ec2.describe_route_tables()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
main route tables with direct Internet Gateway (``igw-*``) default routes
(implicitly exposing new subnets), blackhole routes, and cross-VPC peering
default-route leaks.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"
_ANY_V6 = "::/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("route_table_count", "Total VPC route tables inspected", "int"),
    ("finding_count", "Number of route-table perimeter findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_route_tables(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    resp = ec2_client.describe_route_tables()
    return list(resp.get("RouteTables") or [])


def audit_aws_route_tables(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    rts = payload.get("route_tables")
    if rts is None:
        rts = fetch_aws_route_tables(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for rt in rts:
        rt_id = str(rt.get("RouteTableId") or "unknown")
        assocs = rt.get("Associations") or []
        is_main = any(bool(a.get("Main", False)) for a in assocs)
        for r in (rt.get("Routes") or []):
            dest = str(r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or "")
            gw = str(r.get("GatewayId") or "")
            pcx = str(r.get("VpcPeeringConnectionId") or "")
            state = str(r.get("State") or "active").lower()
            if state == "blackhole":
                findings.append({
                    "code": "RT-BLACKHOLE-ROUTE",
                    "severity": "medium",
                    "route_table_id": rt_id,
                    "destination": dest,
                    "detail": f"Route table {rt_id} contains a blackhole route for {dest}.",
                    "remediation": "Remove stale blackhole routes or restore the target NAT/TGW/peering attachment.",
                })
            if dest in (_ANY_V4, _ANY_V6) and gw.startswith("igw-") and is_main:
                findings.append({
                    "code": "RT-MAIN-TABLE-DIRECT-IGW",
                    "severity": "high",
                    "route_table_id": rt_id,
                    "destination": dest,
                    "gateway_id": gw,
                    "detail": f"Main route table {rt_id} routes {dest} directly to Internet Gateway {gw}; new subnets become public by default.",
                    "remediation": "Keep the main route table private and attach explicit public route tables only to DMZ subnets.",
                })
            if dest in (_ANY_V4, _ANY_V6) and pcx.startswith("pcx-"):
                findings.append({
                    "code": "RT-DEFAULT-ROUTE-OVER-PEERING",
                    "severity": "high",
                    "route_table_id": rt_id,
                    "destination": dest,
                    "detail": f"Route table {rt_id} points {dest} to VPC Peering {pcx}, bypassing inspection firewall.",
                    "remediation": "Route only specific remote VPC CIDRs over peering; use Transit Gateway + Network Firewall for egress.",
                })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_route_table_sandbox.v1",
        "region": region,
        "mode": mode,
        "route_table_count": len(rts),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-route-table-sandbox/audit")
async def api_aws_route_table_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_route_tables(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
