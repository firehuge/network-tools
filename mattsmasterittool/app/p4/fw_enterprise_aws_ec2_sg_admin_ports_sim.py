"""Moto sandbox AWS EC2 Security Group unrestricted admin-port ingress auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("group_id", "EC2 Security Group ID", "text"),
    ("group_name", "Security Group name", "text"),
    ("vpc_id", "VPC ID", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("exposed_admin_ports", "Admin ports open to all IPv4", "list"),
    ("exposed_count", "Number of exposed admin ports", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_ADMIN_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}
_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"


def audit_aws_ec2_sg_admin_ports(
    region: str = "us-east-1",
    group_ids: list[str] | None = None,
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    kwargs: dict[str, Any] = {}
    if group_ids:
        kwargs["GroupIds"] = list(group_ids)
    sgs = client.describe_security_groups(**kwargs).get("SecurityGroups") or []
    rows: list[dict[str, Any]] = []
    for sg in sgs:
        gid = str(sg.get("GroupId", ""))
        gname = str(sg.get("GroupName", ""))
        vpc_id = str(sg.get("VpcId", ""))
        exposed: list[str] = []
        findings: list[str] = []
        for perm in sg.get("IpPermissions") or []:
            proto = str(perm.get("IpProtocol", ""))
            has_any_v4 = any(str(r.get("CidrIp", "")) == _ANY_V4 for r in (perm.get("IpRanges") or []))
            if not has_any_v4:
                continue
            if proto == "-1":
                exposed.append("ALL")
                findings.append("Unrestricted all-protocol ingress from any IPv4 exposes all admin ports")
                continue
            fport = perm.get("FromPort")
            tport = perm.get("ToPort")
            if fport is None or tport is None:
                continue
            for p, label in _ADMIN_PORTS.items():
                if int(fport) <= p <= int(tport):
                    tag = f"{label}:{p}"
                    if tag not in exposed:
                        exposed.append(tag)
                        findings.append(f"Admin port {label} ({p}/{proto}) open to any IPv4")
        risk = "high" if exposed else "low"
        rows.append({
            "group_id": gid,
            "group_name": gname,
            "vpc_id": vpc_id,
            "verification_tier": "sandbox",
            "exposed_admin_ports": exposed,
            "exposed_count": len(exposed),
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_ec2_sg_admin_ports_sim",
        "verification_tier": "sandbox",
        "total_groups": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-ec2-sg-admin-ports-sim/audit")
async def api_audit_aws_ec2_sg_admin_ports(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    gids = payload.get("group_ids") if isinstance(payload, dict) else None
    return audit_aws_ec2_sg_admin_ports(region=region, group_ids=gids)


def register(app, T=None):
    app.include_router(router)
