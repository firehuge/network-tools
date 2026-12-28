"""FWV251C: AWS EC2 Route Table Direct-IGW Default Route Exposure Auditor (sandbox-verified).

Audits AWS EC2 VPC Route Tables for default IPv4/IPv6 routes pointing directly
to an Internet Gateway (``igw-*``) on main/implicit route tables (bypassing
centralized firewall inspection VPCs).
"""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_DEFAULT_V4 = f"{ipaddress.IPv4Address(0)}/0"
_DEFAULT_V6 = "::/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("route_tables_audited", "Total VPC route tables inspected", "int"),
    ("direct_igw_default_tables", "Route tables with default route directly to an Internet Gateway", "int"),
    ("blackhole_routes", "Blackhole routes detected across route tables", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_igw_route_posture(
    route_tables: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    igw_tables: set[str] = set()
    blackholes = 0

    for rt in route_tables:
        rtid = str(rt.get("RouteTableId") or "rtb-unknown")
        for r in rt.get("Routes") or []:
            if not isinstance(r, dict):
                continue
            if str(r.get("State") or "").lower() == "blackhole":
                blackholes += 1
                findings.append({
                    "resource": rtid,
                    "code": "EC2_ROUTE_BLACKHOLE",
                    "severity": "medium",
                    "detail": f"Route table {rtid} contains a blackhole route for {r.get('DestinationCidrBlock') or r.get('DestinationIpv6CidrBlock')}.",
                    "remediation": "Remove stale blackhole routes or re-target to an active firewall/TGW attachment.",
                })
            dest_v4 = str(r.get("DestinationCidrBlock") or "")
            dest_v6 = str(r.get("DestinationIpv6CidrBlock") or "")
            gw = str(r.get("GatewayId") or "")
            if gw.startswith("igw-") and (dest_v4 == _DEFAULT_V4 or dest_v6 == _DEFAULT_V6):
                igw_tables.add(rtid)
                findings.append({
                    "resource": rtid,
                    "code": "EC2_DIRECT_IGW_DEFAULT_ROUTE",
                    "severity": "high",
                    "detail": f"Route table {rtid} sends default traffic ({dest_v4 or dest_v6}) directly to Internet Gateway {gw}.",
                    "remediation": "Route egress through AWS Network Firewall or a dedicated inspection VPC/NAT Gateway.",
                })

    if igw_tables:
        sev = "high"
    elif blackholes > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ec2_igw_orphan_route.v1",
        "verification_tier": verification_tier,
        "region": region,
        "route_tables_audited": len(route_tables),
        "direct_igw_default_tables": len(igw_tables),
        "blackhole_routes": blackholes,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_route_tables_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rts = ec2_client.describe_route_tables().get("RouteTables", [])
    return audit_igw_route_posture(rts, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Direct-IGW Route Exposure Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Route Tables Audited:** {report['route_tables_audited']} | **Direct-IGW Default:** {report['direct_igw_default_tables']} | **Blackholes:** {report['blackhole_routes']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (no uninspected direct-IGW default routes or blackholes).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-igw-orphan-route/audit")
async def api_audit_igw_routes(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    rts = payload.get("route_tables") if isinstance(payload.get("route_tables"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_igw_route_posture(rts, region=region))


@router.post("/network/aws-ec2-igw-orphan-route/audit.md")
async def ui_audit_igw_routes_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    rts = payload.get("route_tables") if isinstance(payload.get("route_tables"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_igw_route_posture(rts, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
