"""AWS EC2 Dangling Elastic IP (EIP) Takeover & Exposure Auditor - Moto Sandbox (FWV235D).

Audits AWS Elastic IPs via live ``boto3`` ``ec2.describe_addresses()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
unassociated/dangling Elastic IPs (risking stale DNS A-record hijack if
released, plus idle hourly cost) and legacy EC2-Classic domain EIPs.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("eip_count", "Total Elastic IPs inspected", "int"),
    ("unassociated_count", "Number of unassociated/dangling Elastic IPs", "int"),
    ("finding_count", "Number of EIP takeover/hygiene findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_elastic_ips(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    return list(ec2_client.describe_addresses().get("Addresses") or [])


def audit_aws_elastic_ips(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    addrs = payload.get("addresses")
    if addrs is None:
        addrs = fetch_aws_elastic_ips(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    unassoc = 0
    for a in addrs:
        alloc = str(a.get("AllocationId") or a.get("PublicIp") or "unknown")
        domain = str(a.get("Domain") or "vpc").lower()
        if not a.get("AssociationId") and not a.get("NetworkInterfaceId") and not a.get("InstanceId"):
            unassoc += 1
            findings.append({
                "code": "EIP-UNASSOCIATED-DANGLING",
                "severity": "medium",
                "allocation_id": alloc,
                "detail": f"Elastic IP {alloc} is unassociated (idle cost + subdomain takeover risk if DNS still points to it).",
                "remediation": "Verify no DNS A/AAAA records reference this IP, then release the unused Elastic IP.",
            })
        if domain != "vpc":
            findings.append({
                "code": "EIP-LEGACY-STANDARD-DOMAIN",
                "severity": "low",
                "allocation_id": alloc,
                "detail": f"Elastic IP {alloc} is allocated in legacy domain '{domain}' instead of 'vpc'.",
                "remediation": "Migrate Elastic IP allocations to VPC domain.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_eip_dangling_sandbox.v1",
        "region": region,
        "mode": mode,
        "eip_count": len(addrs),
        "unassociated_count": unassoc,
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-eip-dangling-sandbox/audit")
async def api_aws_eip_dangling_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_elastic_ips(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
