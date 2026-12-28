"""AWS Managed Prefix List CIDR Hygiene Auditor - Moto Sandbox (FWV234C).

Audits customer-managed AWS Prefix Lists via live ``boto3``
``ec2.describe_managed_prefix_lists()`` and ``get_managed_prefix_list_entries()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
wildcard ``0.0.0.0/0`` / ``::/0`` entries inside allowlist prefix lists (which
silently open every Security Group or Route Table referencing the list) and
overly broad ``/8`` or wider IPv4 blocks.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"
_ANY_V6 = "::/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("prefix_list_count", "Customer-managed prefix lists inspected", "int"),
    ("finding_count", "Number of prefix-list CIDR hygiene findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_prefix_lists(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    pls = list(ec2_client.describe_managed_prefix_lists().get("PrefixLists") or [])
    out: List[Dict[str, Any]] = []
    for pl in pls:
        if str(pl.get("OwnerId") or "").upper() == "AWS":
            continue
        pl_id = str(pl.get("PrefixListId") or "")
        entries = list(ec2_client.get_managed_prefix_list_entries(PrefixListId=pl_id).get("Entries") or [])
        item = dict(pl)
        item["Entries"] = entries
        out.append(item)
    return out


def audit_aws_prefix_lists(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    pls = payload.get("prefix_lists")
    if pls is None:
        pls = fetch_aws_prefix_lists(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for pl in pls:
        pl_id = str(pl.get("PrefixListId") or "unknown")
        name = str(pl.get("PrefixListName") or pl_id)
        for ent in (pl.get("Entries") or []):
            cidr = str(ent.get("Cidr") or "").strip()
            if cidr in (_ANY_V4, _ANY_V6):
                findings.append({
                    "code": "PREFIXLIST-WILDCARD-ANY-CIDR",
                    "severity": "critical",
                    "prefix_list_id": pl_id,
                    "name": name,
                    "cidr": cidr,
                    "detail": f"Managed Prefix List '{name}' ({pl_id}) contains wildcard CIDR {cidr}, opening every referencing SG/RT.",
                    "remediation": "Remove 0.0.0.0/0 and ::/0 from shared prefix lists and scope to explicit corporate/partner CIDRs.",
                })
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4 and net.prefixlen <= 8:
                    findings.append({
                        "code": "PREFIXLIST-OVERBROAD-IPV4-BLOCK",
                        "severity": "high",
                        "prefix_list_id": pl_id,
                        "name": name,
                        "cidr": cidr,
                        "detail": f"Managed Prefix List '{name}' ({pl_id}) contains overly broad IPv4 block {cidr} (/{net.prefixlen}).",
                        "remediation": "Narrow the prefix list entry to the specific /24-/32 subnets required.",
                    })
            except ValueError:
                pass

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_prefix_list_sandbox.v1",
        "region": region,
        "mode": mode,
        "prefix_list_count": len(pls),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-prefix-list-sandbox/audit")
async def api_aws_prefix_list_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_prefix_lists(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
