"""AWS Transit Gateway & VPC Peering Segmentation Live boto3 Sandbox-Sim FW Auditor (FWV231D).

Audits AWS Transit Gateways and VPC Peering connections via real
``boto3.client("ec2")`` (compatible with live AWS or Moto/LocalStack
``sandbox`` emulators) or offline snapshots: flags auto-accept shared
attachments, flat default route-table association (bypassing inspection VPCs),
and active uninspected VPC peering links.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("region", "AWS region audited", "text"),
    ("tgw_count", "Total Transit Gateways discovered", "int"),
    ("auto_accept_tgw_count", "Transit Gateways with AutoAcceptSharedAttachments enabled", "int"),
    ("default_rt_assoc_tgw_count", "Transit Gateways with flat DefaultRouteTableAssociation enabled", "int"),
    ("active_peering_count", "Active VPC Peering connections bypassing hub inspection", "int"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_tgw_and_peering(region: str = "us-east-1", client: Any = None) -> dict[str, Any]:
    """Collect Transit Gateways and VPC Peering connections via real boto3 EC2."""
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    tgws = client.describe_transit_gateways().get("TransitGateways") or []
    peers = client.describe_vpc_peering_connections().get("VpcPeeringConnections") or []
    return {"transit_gateways": tgws, "vpc_peering_connections": peers}


def _evaluate_aws_tgw_peering(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    region = str(payload.get("region") or "us-east-1").strip()
    if client is not None or payload.get("use_boto3"):
        snap = collect_aws_tgw_and_peering(region=region, client=client)
        tgws = snap["transit_gateways"]
        peers = snap["vpc_peering_connections"]
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        tgws = list(payload.get("transit_gateways") or [])
        peers = list(payload.get("vpc_peering_connections") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    auto_accept = 0
    default_rt = 0
    for tgw in tgws:
        if not isinstance(tgw, dict):
            continue
        opts = tgw.get("Options") or {}
        if str(opts.get("AutoAcceptSharedAttachments", "")).lower() == "enable":
            auto_accept += 1
        if str(opts.get("DefaultRouteTableAssociation", "")).lower() == "enable":
            default_rt += 1

    active_peers = sum(
        1
        for p in peers
        if isinstance(p, dict) and str((p.get("Status") or {}).get("Code", "")).lower() in ("active", "pending-acceptance")
    )

    findings: list[str] = []
    if auto_accept > 0:
        findings.append("aws_tgw_auto_accept_shared_attachments_enabled")
    if default_rt > 0:
        findings.append("aws_tgw_flat_default_route_table_bypasses_inspection_vpc")
    if active_peers > 0 and not bool(payload.get("peering_firewall_inspected", False)):
        findings.append("aws_vpc_peering_bypasses_central_firewall_inspection")
    if not bool(payload.get("tgw_flow_logs_enabled", True)):
        findings.append("aws_tgw_flow_logs_disabled")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "region": region,
        "tgw_count": len(tgws),
        "auto_accept_tgw_count": auto_accept,
        "default_rt_assoc_tgw_count": default_rt,
        "active_peering_count": active_peers,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-tgw-peering-segmentation-sandbox-sim/audit")
async def api_audit_aws_tgw_peering(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_tgw_peering(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
