"""AWS EC2 IMDSv2 Hop-Limit, Public-IP & Multi-ENI Auditor - Moto Sandbox (FWV233C).

Audits AWS EC2 instances via live ``boto3`` ``ec2.describe_instances()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
IMDSv1-permitted instances (``HttpTokens != required``), excessive IMDS hop
limits (``HttpPutResponseHopLimit > 1``), direct public IPv4 exposure, and
multi-homed ENI bridging across security zones.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("instance_count", "Total EC2 instances inspected", "int"),
    ("finding_count", "Number of EC2 IMDSv2/ENI/public-IP findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_ec2_instances(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    resp = ec2_client.describe_instances()
    out: List[Dict[str, Any]] = []
    for resv in (resp.get("Reservations") or []):
        out.extend(resv.get("Instances") or [])
    return out


def audit_aws_ec2_imdsv2_eni(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    instances = payload.get("instances")
    if instances is None:
        instances = fetch_aws_ec2_instances(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for inst in instances:
        iid = str(inst.get("InstanceId") or "unknown")
        state = str((inst.get("State") or {}).get("Name") or "running").lower()
        if state == "terminated":
            continue
        meta = inst.get("MetadataOptions") or {}
        if str(meta.get("HttpEndpoint") or "enabled").lower() == "enabled":
            if str(meta.get("HttpTokens") or "optional").lower() != "required":
                findings.append({
                    "code": "EC2-IMDSV1-ALLOWED",
                    "severity": "high",
                    "instance_id": iid,
                    "detail": f"EC2 instance {iid} allows IMDSv1 (HttpTokens={meta.get('HttpTokens', 'optional')}), exposing IAM creds to SSRF.",
                    "remediation": "Enforce HttpTokens=required (IMDSv2 only) via modify-instance-metadata-options.",
                })
            if int(meta.get("HttpPutResponseHopLimit") or 1) > 1:
                findings.append({
                    "code": "EC2-IMDSV2-HOP-LIMIT-HIGH",
                    "severity": "medium",
                    "instance_id": iid,
                    "detail": f"EC2 instance {iid} has HttpPutResponseHopLimit={meta.get('HttpPutResponseHopLimit')} (>1), allowing container credential theft.",
                    "remediation": "Set HttpPutResponseHopLimit=1 unless explicitly required for nested container networking.",
                })
        if inst.get("PublicIpAddress"):
            findings.append({
                "code": "EC2-DIRECT-PUBLIC-IP",
                "severity": "medium",
                "instance_id": iid,
                "detail": f"EC2 instance {iid} has a direct public IPv4 address attached.",
                "remediation": "Place workloads in private subnets behind an ALB/WAF or SSM Session Manager.",
            })
        enis = inst.get("NetworkInterfaces") or []
        subnets = {str(e.get("SubnetId") or "") for e in enis if e.get("SubnetId")}
        if len(subnets) > 1:
            findings.append({
                "code": "EC2-MULTI-SUBNET-ENI-BRIDGE",
                "severity": "high",
                "instance_id": iid,
                "detail": f"EC2 instance {iid} attaches ENIs across {len(subnets)} subnets, risking lateral zone bypass.",
                "remediation": "Restrict dual-homed ENIs strictly to approved network virtual appliances/firewalls.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_ec2_imdsv2_eni_sandbox.v1",
        "region": region,
        "mode": mode,
        "instance_count": len(instances),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-ec2-imdsv2-eni-sandbox/audit")
async def api_aws_ec2_imdsv2_eni_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_ec2_imdsv2_eni(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
