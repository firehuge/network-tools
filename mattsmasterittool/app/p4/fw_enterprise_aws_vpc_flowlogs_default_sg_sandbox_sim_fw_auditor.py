"""AWS EC2 VPC Flow Logs & Default-SG Lockdown Live boto3 Sandbox-Sim FW Auditor (FWV230D).

Audits AWS VPC Flow Logs coverage and CIS AWS Foundations default Security Group
lockdown via real ``boto3.client("ec2")`` (compatible with live AWS or
Moto/LocalStack ``sandbox`` emulators) or offline snapshots.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("region", "AWS region audited", "text"),
    ("vpc_count", "Total VPCs discovered", "int"),
    ("vpcs_without_flow_logs", "VPCs lacking active Flow Logs", "int"),
    ("permissive_default_sgs", "Default Security Groups with non-empty ingress or egress rules", "int"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_vpc_flowlogs_and_default_sgs(region: str = "us-east-1", client: Any = None) -> dict[str, Any]:
    """Collect VPCs, Flow Logs, and default Security Groups via real boto3 EC2."""
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    vpcs = client.describe_vpcs().get("Vpcs") or []
    fls = client.describe_flow_logs().get("FlowLogs") or []
    sgs = client.describe_security_groups().get("SecurityGroups") or []
    fl_vpc_ids = {str(fl.get("ResourceId", "")) for fl in fls if fl.get("ResourceId")}
    default_sgs = [sg for sg in sgs if str(sg.get("GroupName", "")) == "default"]
    return {
        "vpcs": [str(v.get("VpcId", "")) for v in vpcs if v.get("VpcId")],
        "flow_log_vpc_ids": sorted(fl_vpc_ids),
        "default_sgs": default_sgs,
    }


def _evaluate_aws_vpc_flowlogs(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    region = str(payload.get("region") or "us-east-1").strip()
    if client is not None or payload.get("use_boto3"):
        snap = collect_aws_vpc_flowlogs_and_default_sgs(region=region, client=client)
        vpcs = snap["vpcs"]
        fl_set = set(snap["flow_log_vpc_ids"])
        default_sgs = snap["default_sgs"]
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        vpcs = list(payload.get("vpcs") or [])
        fl_set = set(payload.get("flow_log_vpc_ids") or [])
        default_sgs = list(payload.get("default_sgs") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    vpcs_no_fl = sum(1 for v in vpcs if v not in fl_set)
    perm_default = sum(
        1
        for sg in default_sgs
        if isinstance(sg, dict) and (len(sg.get("IpPermissions") or []) > 0 or len(sg.get("IpPermissionsEgress") or []) > 0)
    )

    findings: list[str] = []
    if vpcs_no_fl > 0:
        findings.append("aws_vpc_missing_active_flow_logs")
    if perm_default > 0:
        findings.append("aws_default_security_group_allows_ingress_or_egress")
    if not bool(payload.get("imds_v2_enforced", True)):
        findings.append("aws_ec2_imdsv2_not_enforced_vpc_wide")
    if not bool(payload.get("ebs_encryption_by_default", True)):
        findings.append("aws_ebs_encryption_by_default_disabled")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "region": region,
        "vpc_count": len(vpcs),
        "vpcs_without_flow_logs": vpcs_no_fl,
        "permissive_default_sgs": perm_default,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-vpc-flowlogs-default-sg-sandbox-sim/audit")
async def api_audit_aws_vpc_flowlogs(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_vpc_flowlogs(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
