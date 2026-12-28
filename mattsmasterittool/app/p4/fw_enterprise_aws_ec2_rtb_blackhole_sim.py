"""Moto sandbox AWS EC2 VPC route table blackhole and unassociated orphan route table auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("route_table_id", "EC2 Route Table ID", "text"),
    ("vpc_id", "VPC ID", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("route_count", "Total routes in table", "int"),
    ("blackhole_route_count", "Routes in blackhole state", "int"),
    ("has_default_igw_route", "Has 0/0 route to an Internet Gateway", "bool"),
    ("association_count", "Subnet or main associations", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"


def audit_aws_ec2_rtb_blackhole(
    region: str = "us-east-1",
    route_table_ids: list[str] | None = None,
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    kwargs: dict[str, Any] = {}
    if route_table_ids:
        kwargs["RouteTableIds"] = list(route_table_ids)
    rtbs = client.describe_route_tables(**kwargs).get("RouteTables") or []
    rows: list[dict[str, Any]] = []
    for rtb in rtbs:
        rid = str(rtb.get("RouteTableId", ""))
        vpc_id = str(rtb.get("VpcId", ""))
        routes = rtb.get("Routes") or []
        assocs = rtb.get("Associations") or []
        tags = {str(t.get("Key", "")).lower(): str(t.get("Value", "")).lower() for t in (rtb.get("Tags") or [])}
        blackholes = 0
        has_igw = False
        findings: list[str] = []
        for rt in routes:
            if str(rt.get("State", "")).lower() == "blackhole":
                blackholes += 1
                findings.append(f"Blackhole route to {rt.get('DestinationCidrBlock') or rt.get('DestinationIpv6CidrBlock')}")
            dst = str(rt.get("DestinationCidrBlock", ""))
            gw = str(rt.get("GatewayId", ""))
            if dst == _ANY_V4 and gw.startswith("igw-"):
                has_igw = True
        is_private_tagged = "private" in tags.get("name", "") or tags.get("tier") == "private"
        if is_private_tagged and has_igw:
            findings.append("Private-tagged route table has a direct default route to an Internet Gateway")
        if len(assocs) == 0:
            findings.append("Route table has zero subnet/main associations (orphan configuration drift)")
        if blackholes > 0 or (is_private_tagged and has_igw):
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "route_table_id": rid,
            "vpc_id": vpc_id,
            "verification_tier": "sandbox",
            "route_count": len(routes),
            "blackhole_route_count": blackholes,
            "has_default_igw_route": has_igw,
            "association_count": len(assocs),
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_ec2_rtb_blackhole_sim",
        "verification_tier": "sandbox",
        "total_route_tables": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-ec2-rtb-blackhole-sim/audit")
async def api_audit_aws_ec2_rtb_blackhole(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    rids = payload.get("route_table_ids") if isinstance(payload, dict) else None
    return audit_aws_ec2_rtb_blackhole(region=region, route_table_ids=rids)


def register(app, T=None):
    app.include_router(router)
