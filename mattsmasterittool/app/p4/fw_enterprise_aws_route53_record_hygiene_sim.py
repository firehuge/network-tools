"""Moto sandbox AWS Route 53 hosted zone record hygiene (public RFC 1918 leaks & wildcards) auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("zone_id", "Route 53 hosted zone ID", "text"),
    ("zone_name", "Hosted zone DNS name", "text"),
    ("is_private", "Private VPC hosted zone flag", "bool"),
    ("verification_tier", "Verification tier", "text"),
    ("record_count", "Total resource record sets", "int"),
    ("public_rfc1918_leaks", "RFC 1918 IPs published in public zone", "int"),
    ("wildcard_records", "Wildcard DNS record sets", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)


def audit_aws_route53_record_hygiene(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("route53", region_name=region)
    zones = client.list_hosted_zones().get("HostedZones") or []
    rows: list[dict[str, Any]] = []
    for z in zones:
        zid = str(z.get("Id", ""))
        zname = str(z.get("Name", ""))
        is_priv = bool((z.get("Config") or {}).get("PrivateZone", False))
        rrsets = client.list_resource_record_sets(HostedZoneId=zid).get("ResourceRecordSets") or []
        rfc1918_leaks = 0
        wildcards = 0
        findings: list[str] = []
        for rr in rrsets:
            rname = str(rr.get("Name", ""))
            rtype = str(rr.get("Type", ""))
            if rname.startswith("\\052.") or rname.startswith("*."):
                wildcards += 1
                findings.append(f"Wildcard {rtype} record {rname} widens subdomain attack surface")
            if not is_priv and rtype == "A":
                for rec in rr.get("ResourceRecords") or []:
                    val = str(rec.get("Value", "")).strip()
                    try:
                        addr = ipaddress.IPv4Address(val)
                        if any(addr in net for net in _RFC1918_NETS):
                            rfc1918_leaks += 1
                            findings.append(f"Public zone leaks RFC 1918 IP {val} in A record {rname}")
                    except ValueError:
                        pass
        if rfc1918_leaks > 0:
            risk = "high"
        elif wildcards > 0:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "zone_id": zid,
            "zone_name": zname,
            "is_private": is_priv,
            "verification_tier": "sandbox",
            "record_count": len(rrsets),
            "public_rfc1918_leaks": rfc1918_leaks,
            "wildcard_records": wildcards,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_route53_record_hygiene_sim",
        "verification_tier": "sandbox",
        "total_zones": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-route53-record-hygiene-sim/audit")
async def api_audit_aws_route53_record_hygiene(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_route53_record_hygiene(region=region)


def register(app, T=None):
    app.include_router(router)
