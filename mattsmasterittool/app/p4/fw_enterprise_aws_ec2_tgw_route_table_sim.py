"""FWV255C: Moto Sandbox AWS EC2 Transit Gateway Route Table Segmentation Auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ANY_IPV4 = f"{ipaddress.IPv4Address(0)}/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_tgw_route_tables", "Total Transit Gateway route tables inspected", "int"),
    ("default_flat_route_tables", "Route tables with both DefaultAssociation and DefaultPropagation enabled", "int"),
    ("blackhole_routes_count", "Active blackhole isolation routes present", "int"),
    ("unrestricted_default_routes", "Non-blackhole 0.0.0.0/0 routes on TGW route tables", "int"),
    ("posture_score", "TGW route table segmentation posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable TGW route table findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_tgw_route_table(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_tables: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    tables: list[dict[str, Any]] = []
    if sample_tables is not None:
        tables = sample_tables
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        rtbs = ec2_client.describe_transit_gateway_route_tables().get("TransitGatewayRouteTables", [])
        for rtb in rtbs:
            rid = rtb.get("TransitGatewayRouteTableId", "")
            routes = []
            if rid:
                routes = ec2_client.search_transit_gateway_routes(
                    TransitGatewayRouteTableId=rid,
                    Filters=[{"Name": "state", "Values": ["active", "blackhole"]}],
                ).get("Routes", [])
            entry = dict(rtb)
            entry["_routes"] = routes
            tables.append(entry)

    flat_cnt = 0
    bh_cnt = 0
    any_routes = 0
    findings: list[str] = []

    for tbl in tables:
        rid = str(tbl.get("TransitGatewayRouteTableId", "unknown"))
        if bool(tbl.get("DefaultAssociationRouteTable", False)) and bool(tbl.get("DefaultPropagationRouteTable", False)):
            flat_cnt += 1
            findings.append(
                f"TGW route table {rid} has both DefaultAssociation and DefaultPropagation enabled (flat east-west VPC mesh risk)."
            )
        for rt in tbl.get("_routes", []) or []:
            st = str(rt.get("State", "")).lower()
            dst = str(rt.get("DestinationCidrBlock", "")).strip()
            if st == "blackhole":
                bh_cnt += 1
            elif dst == _ANY_IPV4:
                any_routes += 1
                findings.append(f"TGW route table {rid} has an active {_ANY_IPV4} route; confirm egress passes through inspection firewall VPC.")

    score = max(0, 100 - (flat_cnt * 25) - (any_routes * 20))
    severity = "HIGH" if (flat_cnt > 0 and any_routes > 0) else ("MEDIUM" if (flat_cnt > 0 or any_routes > 0) else "PASS")
    return {
        "region": region,
        "total_tgw_route_tables": len(tables),
        "default_flat_route_tables": flat_cnt,
        "blackhole_routes_count": bh_cnt,
        "unrestricted_default_routes": any_routes,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Transit Gateway Route Table Segmentation Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **TGW RTBs:** `{res['total_tgw_route_tables']}` | **Default Flat:** `{res['default_flat_route_tables']}` | **Blackhole Routes:** `{res['blackhole_routes_count']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["Transit Gateway route tables enforce segmented routing."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-tgw-route-table-sim/audit")
async def api_audit_tgw_rtb(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_tgw_route_table(
        region=str(payload.get("region", "us-east-1")),
        sample_tables=payload.get("sample_tables") if isinstance(payload.get("sample_tables"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-tgw-route-table-sim/audit.md")
async def ui_audit_tgw_rtb_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_tgw_route_table(region=region, sample_tables=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
