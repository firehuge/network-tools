"""AWS VPC Network ACL (NACL) Stateless Perimeter Auditor - Moto Sandbox (FWV232C).

Audits AWS VPC Network ACLs via live ``boto3`` ``ec2.describe_network_acls()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
stateless inbound ``allow`` entries from ``0.0.0.0/0`` or ``::/0`` exposing
sensitive admin/DB ports (22, 3389, 445, 1433, 3306, 5432, 6379, 27017) or
all-protocol (``-1``) traffic, plus unassociated orphaned NACLs.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"
_ANY_V6 = "::/0"
_SENSITIVE_PORTS = {22, 23, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017}

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("nacl_count", "Total Network ACLs inspected", "int"),
    ("finding_count", "Number of NACL stateless perimeter findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_network_acls(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    """Fetch VPC Network ACLs using boto3 EC2 client (supports Moto sandbox)."""
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    resp = ec2_client.describe_network_acls()
    return list(resp.get("NetworkAcls") or [])


def _port_range_hits_sensitive(pr: Dict[str, Any]) -> List[int]:
    if not pr:
        return sorted(_SENSITIVE_PORTS)
    lo = int(pr.get("From", 0))
    hi = int(pr.get("To", 65535))
    return sorted(p for p in _SENSITIVE_PORTS if lo <= p <= hi)


def audit_aws_network_acls(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    nacls = payload.get("network_acls")
    if nacls is None:
        nacls = fetch_aws_network_acls(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for nacl in nacls:
        nacl_id = str(nacl.get("NetworkAclId") or "unknown")
        is_default = bool(nacl.get("IsDefault", False))
        assocs = nacl.get("Associations") or []
        if not is_default and not assocs:
            findings.append({
                "code": "NACL-ORPHANED-UNASSOCIATED",
                "severity": "low",
                "nacl_id": nacl_id,
                "detail": f"Custom Network ACL {nacl_id} has zero subnet associations.",
                "remediation": "Associate the NACL with target subnets or delete unused ACLs.",
            })
        for entry in (nacl.get("Entries") or []):
            rnum = int(entry.get("RuleNumber", 0))
            if rnum == 32767:
                continue
            action = str(entry.get("RuleAction") or "").lower()
            egress = bool(entry.get("Egress", False))
            proto = str(entry.get("Protocol") or "")
            cidr = str(entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or "")
            if action != "allow" or cidr not in (_ANY_V4, _ANY_V6):
                continue
            if not egress:
                if proto == "-1":
                    findings.append({
                        "code": "NACL-INBOUND-ANY-ALL-PROTO",
                        "severity": "critical",
                        "nacl_id": nacl_id,
                        "rule_number": rnum,
                        "detail": f"NACL {nacl_id} rule #{rnum} allows ALL protocols (-1) inbound from {cidr}.",
                        "remediation": "Replace broad inbound allow with explicit application ports and return ephemeral range.",
                    })
                else:
                    hits = _port_range_hits_sensitive(entry.get("PortRange") or {})
                    if hits:
                        findings.append({
                            "code": "NACL-INBOUND-SENSITIVE-PORT-OPEN",
                            "severity": "high",
                            "nacl_id": nacl_id,
                            "rule_number": rnum,
                            "ports": hits,
                            "detail": f"NACL {nacl_id} rule #{rnum} allows inbound sensitive ports {hits} from {cidr}.",
                            "remediation": "Restrict admin/database ports to corporate bastion CIDRs or PrivateLink.",
                        })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_nacl_stateless_sandbox.v1",
        "region": region,
        "mode": mode,
        "nacl_count": len(nacls),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-nacl-stateless-sandbox/audit")
async def api_aws_nacl_stateless_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_network_acls(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
