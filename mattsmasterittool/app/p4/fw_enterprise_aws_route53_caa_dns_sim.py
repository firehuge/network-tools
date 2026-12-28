"""AWS Route 53 Public Hosted Zone CAA & DMARC Record Coverage Auditor (sandbox Moto).

Audits public Route 53 hosted zones via route53.list_hosted_zones and
route53.list_resource_record_sets to verify CAA certificate-issuance restrictions
(RFC 8659) and _dmarc TXT anti-spoofing policies are published.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("hosted_zone_id", "Route 53 Hosted Zone ID", "text"),
    ("zone_name", "DNS hosted zone name", "text"),
    ("is_private_zone", "Whether hosted zone is VPC-private", "bool"),
    ("has_caa", "Whether at least one CAA record is published", "bool"),
    ("has_dmarc", "Whether a _dmarc TXT record with v=DMARC1 is published", "bool"),
    ("record_set_count", "Total resource record sets in the hosted zone", "int"),
    ("risk_level", "Overall public zone CAA/DMARC posture risk level", "enum"),
    ("findings", "List of missing CAA/DMARC posture findings", "list"),
]


def evaluate_route53_caa_dmarc(zones: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for z in zones:
        zid = str(z.get("hosted_zone_id") or "")
        zname = str(z.get("zone_name") or "").rstrip(".").lower()
        is_priv = bool(z.get("is_private_zone", False))
        rrs = list(z.get("record_sets") or [])
        findings: list[str] = []

        has_caa = any(str(r.get("Type") or "").upper() == "CAA" for r in rrs if isinstance(r, dict))
        has_dmarc = False
        for r in rrs:
            if not isinstance(r, dict):
                continue
            rname = str(r.get("Name") or "").rstrip(".").lower()
            rtype = str(r.get("Type") or "").upper()
            if rtype == "TXT" and rname == f"_dmarc.{zname}":
                vals = " ".join(str(x.get("Value") or "") for x in (r.get("ResourceRecords") or []) if isinstance(x, dict))
                if "v=dmarc1" in vals.lower():
                    has_dmarc = True

        if not is_priv:
            if not has_caa:
                findings.append(f"Public zone '{zname}' lacks RFC 8659 CAA record restricting CA certificate issuance")
            if not has_dmarc:
                findings.append(f"Public zone '{zname}' lacks _dmarc.{zname} TXT v=DMARC1 anti-spoofing policy")

        if not is_priv and (not has_caa and not has_dmarc):
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "hosted_zone_id": zid,
                "zone_name": zname,
                "is_private_zone": is_priv,
                "has_caa": has_caa,
                "has_dmarc": has_dmarc,
                "record_set_count": len(rrs),
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_route53_caa_dns_sim",
        "mode": "sandbox",
        "zone_count": len(rows),
        "missing_caa_count": sum(1 for r in rows if not r["is_private_zone"] and not r["has_caa"]),
        "missing_dmarc_count": sum(1 for r in rows if not r["is_private_zone"] and not r["has_dmarc"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_route53_caa_dmarc(r53_client: Any) -> dict[str, Any]:
    listed = list(r53_client.list_hosted_zones().get("HostedZones") or [])
    records: list[dict[str, Any]] = []
    for z in listed:
        zid = str(z.get("Id") or "")
        zname = str(z.get("Name") or "")
        is_priv = bool((z.get("Config") or {}).get("PrivateZone", False))
        rrs = list(r53_client.list_resource_record_sets(HostedZoneId=zid).get("ResourceRecordSets") or [])
        records.append({"hosted_zone_id": zid, "zone_name": zname, "is_private_zone": is_priv, "record_sets": rrs})
    return evaluate_route53_caa_dmarc(records)


@router.post("/api/v1/network/aws-route53-caa-dmarc/audit")
async def api_aws_route53_caa_dmarc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    zones = payload.get("zones")
    if isinstance(zones, list):
        return JSONResponse(evaluate_route53_caa_dmarc(zones))
    return JSONResponse(evaluate_route53_caa_dmarc([]))


@router.get("/network/aws-route53-caa-dmarc/export.md")
async def ui_aws_route53_caa_dmarc_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS Route 53 Public Zone CAA & DMARC Coverage Auditor (sandbox)\n\n"
        "Audits public Route 53 hosted zones for RFC 8659 CAA and _dmarc TXT policy coverage.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
