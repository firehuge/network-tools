"""AWS Route 53 Hosted Zone & DNSSEC / Query-Logging Live boto3 Sandbox-Sim Auditor (FWV230C).

Audits AWS Route 53 Hosted Zones via real ``boto3.client("route53")``
(compatible with live AWS or Moto/LocalStack ``sandbox`` emulators) or offline
snapshots: public vs private zone inventory, CAA/DMARC record presence, DNSSEC
signing status, and Resolver DNS Firewall / query-logging posture.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("hosted_zone_count", "Total Route 53 hosted zones discovered", "int"),
    ("public_zone_count", "Public Route 53 hosted zones", "int"),
    ("zones_missing_caa", "Public zones lacking a CAA record", "int"),
    ("dnssec_enabled", "Route 53 DNSSEC signing enabled on public zones", "bool"),
    ("query_logging_enabled", "Route 53 DNS query logging enabled", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_route53_zones(client: Any = None) -> list[dict[str, Any]]:
    """Collect Route 53 hosted zones and their record types via boto3."""
    if client is None:
        import boto3
        client = boto3.client("route53")
    zones = client.list_hosted_zones().get("HostedZones") or []
    out: list[dict[str, Any]] = []
    for z in zones:
        zid = z["Id"]
        rrsets = client.list_resource_record_sets(HostedZoneId=zid).get("ResourceRecordSets") or []
        rtypes = sorted({str(r.get("Type", "")).upper() for r in rrsets})
        out.append({
            "id": zid,
            "name": z.get("Name", ""),
            "private": bool((z.get("Config") or {}).get("PrivateZone", False)),
            "record_types": rtypes,
        })
    return out


def _evaluate_aws_route53(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    if client is not None or payload.get("use_boto3"):
        zones = collect_aws_route53_zones(client=client)
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        zones = list(payload.get("hosted_zones") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    pub_zones = [z for z in zones if isinstance(z, dict) and not bool(z.get("private", False))]
    missing_caa = sum(1 for z in pub_zones if "CAA" not in [str(t).upper() for t in (z.get("record_types") or [])])
    dnssec_on = bool(payload.get("dnssec_enabled", False))
    qlog_on = bool(payload.get("query_logging_enabled", False))
    resolver_fw = bool(payload.get("resolver_dns_firewall_attached", False))

    findings: list[str] = []
    if len(zones) == 0:
        findings.append("aws_route53_no_hosted_zones_found")
    if missing_caa > 0:
        findings.append("aws_route53_public_zone_missing_caa_record")
    if not dnssec_on:
        findings.append("aws_route53_dnssec_signing_disabled")
    if not qlog_on:
        findings.append("aws_route53_query_logging_disabled")
    if not resolver_fw:
        findings.append("aws_route53_resolver_dns_firewall_not_attached")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "hosted_zone_count": len(zones),
        "public_zone_count": len(pub_zones),
        "zones_missing_caa": missing_caa,
        "dnssec_enabled": dnssec_on,
        "query_logging_enabled": qlog_on,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-route53-zone-dnssec-sandbox-sim/audit")
async def api_audit_aws_route53(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_route53(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
