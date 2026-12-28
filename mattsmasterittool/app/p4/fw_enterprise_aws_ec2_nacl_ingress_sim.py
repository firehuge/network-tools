"""Moto sandbox AWS EC2 Network ACL stateless inbound all-protocol and admin-port auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("network_acl_id", "EC2 Network ACL ID", "text"),
    ("vpc_id", "VPC ID", "text"),
    ("is_default", "Whether default VPC NACL", "bool"),
    ("verification_tier", "Verification tier", "text"),
    ("unrestricted_ingress_rules", "Inbound rules allowing any IPv4 on all/admin ports", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"
_SENSITIVE_PORTS = (22, 23, 445, 3389, 5985, 5986)


def audit_aws_ec2_nacl_ingress(
    region: str = "us-east-1",
    nacl_ids: list[str] | None = None,
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("ec2", region_name=region)
    kwargs: dict[str, Any] = {}
    if nacl_ids:
        kwargs["NetworkAclIds"] = list(nacl_ids)
    nacls = client.describe_network_acls(**kwargs).get("NetworkAcls") or []
    rows: list[dict[str, Any]] = []
    for acl in nacls:
        aid = str(acl.get("NetworkAclId", ""))
        vpc_id = str(acl.get("VpcId", ""))
        is_def = bool(acl.get("IsDefault", False))
        open_rules = 0
        findings: list[str] = []
        for entry in acl.get("Entries") or []:
            if bool(entry.get("Egress", False)):
                continue
            if str(entry.get("RuleAction", "")).lower() != "allow":
                continue
            if str(entry.get("CidrBlock", "")) != _ANY_V4:
                continue
            rnum = int(entry.get("RuleNumber", 0) or 0)
            if rnum == 32767:
                continue
            proto = str(entry.get("Protocol", ""))
            if proto == "-1":
                open_rules += 1
                findings.append(f"Inbound NACL rule #{rnum} allows all protocols from any IPv4")
                continue
            pr = entry.get("PortRange") or {}
            fport = pr.get("From")
            tport = pr.get("To")
            if fport is not None and tport is not None:
                hits = [p for p in _SENSITIVE_PORTS if int(fport) <= p <= int(tport)]
                if hits:
                    open_rules += 1
                    findings.append(f"Inbound NACL rule #{rnum} allows admin port(s) {hits} from any IPv4")
        risk = "high" if open_rules > 0 else "low"
        rows.append({
            "network_acl_id": aid,
            "vpc_id": vpc_id,
            "is_default": is_def,
            "verification_tier": "sandbox",
            "unrestricted_ingress_rules": open_rules,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_ec2_nacl_ingress_sim",
        "verification_tier": "sandbox",
        "total_nacls": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-ec2-nacl-ingress-sim/audit")
async def api_audit_aws_ec2_nacl_ingress(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    nids = payload.get("nacl_ids") if isinstance(payload, dict) else None
    return audit_aws_ec2_nacl_ingress(region=region, nacl_ids=nids)


def register(app, T=None):
    app.include_router(router)
