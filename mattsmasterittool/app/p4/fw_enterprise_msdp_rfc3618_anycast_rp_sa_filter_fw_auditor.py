"""Enterprise Multicast MSDP (RFC 3618) & Anycast-RP Source-Active (SA) Filter & Inter-Domain Spoofing Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MSDP_ANYCAST_RP_SA_FILTER_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('msdp_tcp_639_md5_ao_and_loopback_peering', 'MSDP TCP/639 peerings require TCP-AO or MD5 authentication, loopback-only source binding, and explicit peer-ACL allowlists', 'CRITICAL', 25, 'Enforce TCP-AO/MD5 passwords and strict loopback /32 ACLs on TCP/639 for all MSDP Anycast-RP and inter-domain peers.'), ('sa_filter_blocks_bogon_and_private_groups', 'Inbound/outbound MSDP Source-Active (SA) filters block RFC 1918/bogon sources, Auto-RP 224.0.1.39/40, and admin-scoped 239.0.0.0/8 leaks', 'CRITICAL', 25, 'Apply strict MSDP SA-filter-in and SA-filter-out route-maps blocking bogons, link-local, Auto-RP, and unauthorized 239/8 groups.'), ('sa_cache_limit_and_per_peer_rate_ceiling', 'Every MSDP peer enforces strict SA-cache entry ceilings and SA-message rate limits to prevent RP memory exhaustion DoS', 'HIGH', 20, 'Configure per-peer MSDP sa-limit ceilings and SA-request rate limiting on all enterprise Rendezvous Points.'), ('anycast_rp_ttl_threshold_and_mesh_group_loop_guard', 'Anycast-RP clusters use MSDP mesh-groups or RFC 4610 PIM Anycast-RP with RPF validation and multicast TTL scoping', 'HIGH', 15, 'Place intra-domain Anycast-RPs into a dedicated MSDP mesh-group (or migrate to RFC 4610 PIM Anycast-RP) with RPF checks enabled.'), ('msdp_sa_limit_exceeded_and_flap_siem_alerts', 'MSDP SA-limit breaches, unauthorized group advertisements, and TCP/639 auth failures stream alerts to central SIEM', 'MEDIUM', 15, 'Forward MSDP peer-reset, auth-failure, and SA-limit-exceeded syslogs to NOC/SIEM for multicast DoS and spoofing detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'campus-anycast-msdp-rp-01', 'platform': 'nxos-iosxe-junos-msdp-rp', 'cidr': '203.0.113.252/32', 'msdp_tcp_639_md5_ao_and_loopback_peering': True, 'sa_filter_blocks_bogon_and_private_groups': True, 'sa_cache_limit_and_per_peer_rate_ceiling': True, 'anycast_rp_ttl_threshold_and_mesh_group_loop_guard': True, 'msdp_sa_limit_exceeded_and_flap_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 3618 (MSDP)', 'RFC 3446 (Anycast-RP MSDP)', 'RFC 4610 (Anycast-RP PIM)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("msdp_rps")
    items = [x for x in raw_items if isinstance(x, dict)] if isinstance(raw_items, list) and raw_items else [_DEFAULT_ITEM]

    findings: list[dict[str, Any]] = []
    total_possible = 0
    total_earned = 0

    for item in items:
        target = str(item.get("name") or item.get("host") or "unnamed-target")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        for key, desc, severity, weight, remediation in _CHECKS:
            total_possible += weight
            if bool(item.get(key, False)):
                total_earned += weight
            else:
                findings.append(
                    {
                        "target": target,
                        "platform": platform,
                        "cidr": cidr,
                        "control": key,
                        "severity": severity,
                        "description": desc,
                        "remediation": remediation,
                    }
                )

    score = int(round((total_earned / total_possible) * 100)) if total_possible else 0
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    if crit > 0 or score < 70:
        status = "FAIL"
    elif high > 0 or score < 90:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "audited_count": len(items),
        "critical_findings": crit,
        "high_findings": high,
        "findings": findings,
        "standards": list(_STANDARDS),
    }


@router.post("/api/v1/network/msdp-anycast-rp-sa-filter-sec/audit")
async def audit_endpoint(request: Request) -> dict[str, Any]:
    """Authenticated audit endpoint."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router with FastAPI app."""
    app.include_router(router)
