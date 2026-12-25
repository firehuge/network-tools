"""Enterprise IPv6 NUD (RFC 7048) & Router-Solicitation Flood / Neighbor-Cache Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_NUD_RFC7048_RS_FLOOD_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7048 (Neighbor Unreachability Detection Is Too Impatient)', 'RFC 6583 (Operational Neighbor Discovery Problems - NDP Cache Exhaustion)', 'RFC 4861 (Neighbor Discovery for IP version 6)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv6_ndp_incomplete_neighbor_cache_cap_and_rfc6583_prioritization', 'All IPv6 L3 gateways enforce per-interface `INCOMPLETE` NDP neighbor-cache caps and `RFC 6583` prioritization so scanning a `/64` cannot evict active hosts', 'CRITICAL', 25, 'Configure per-interface IPv6 `INCOMPLETE` neighbor-cache limits and `RFC 6583` NDP queue prioritization.'), ('icmpv6_router_solicitation_and_ns_rate_limited_in_copp', 'Control-Plane Policing (`CoPP`) rate-limits inbound ICMPv6 Router Solicitations (`Type 133`) and Neighbor Solicitations (`Type 135`) on access/DMZ SVIs', 'CRITICAL', 25, 'Apply CoPP rate limits for ICMPv6 `Type 133` (RS) and `Type 135` (NS) across all IPv6 gateway interfaces.'), ('rfc7048_nud_exponential_backoff_tuned_against_flap_blackholes', 'IPv6 gateways tune `RFC 7048` Neighbor Unreachability Detection (`NUD`) retry backoff so transient L2 congestion does not falsely declare active next-hops unreachable', 'HIGH', 20, 'Enable `RFC 7048` NUD exponential backoff / conservative `nd nud` retry timers on IPv6 L3 gateways.'), ('unallocated_ipv6_subnet_null0_route_or_dhcpv6_glean_throttle_active', 'Routers throttle host-route glean/punt packets on sparsely populated `/64` subnets and use `/127` (`RFC 6164`) on all point-to-point router links', 'HIGH', 15, 'Use `/127` (`RFC 6164`) on all IPv6 point-to-point links and throttle NDP glean punts on `/64` access VLANs.'), ('ndp_cache_exhaustion_and_rs_flood_drops_streamed_siem', 'IPv6 NDP neighbor-cache saturation warnings and CoPP `RS`/`NS` drop bursts stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Export IPv6 NDP cache-utilization and CoPP ICMPv6 drop alarms to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ipv6-gw-nud-01', 'platform': 'iosxe-nxos-junos-arista-panos-fortios-vyos', 'cidr': '2001:db8:284::/48', 'ipv6_ndp_incomplete_neighbor_cache_cap_and_rfc6583_prioritization': True, 'icmpv6_router_solicitation_and_ns_rate_limited_in_copp': True, 'rfc7048_nud_exponential_backoff_tuned_against_flap_blackholes': True, 'unallocated_ipv6_subnet_null0_route_or_dhcpv6_glean_throttle_active': True, 'ndp_cache_exhaustion_and_rs_flood_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-nud-rfc7048-rs-flood-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_l3_gateways') or data.get("items") or [_DEFAULT_ITEM]
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [_DEFAULT_ITEM]

    results: List[Dict[str, Any]] = []
    passing = 0
    total_score = 0

    for idx, entry in enumerate(raw_items):
        item = entry if isinstance(entry, dict) else {}
        name = str(item.get("name") or f"node-{idx + 1}")
        platform = str(item.get("platform") or _DEFAULT_ITEM["platform"])
        cidr = str(item.get("cidr") or _DEFAULT_ITEM["cidr"])

        score = 0
        failed: List[Dict[str, Any]] = []
        for key, label, severity, weight, remediation in _CHECKS:
            if bool(item.get(key, False)):
                score += weight
            else:
                failed.append(
                    {
                        "check": key,
                        "label": label,
                        "severity": severity,
                        "weight": weight,
                        "remediation": remediation,
                    }
                )

        compliant = score >= 85
        if compliant:
            passing += 1
        total_score += score
        results.append(
            {
                "name": name,
                "platform": platform,
                "cidr": cidr,
                "score": score,
                "compliant": compliant,
                "failed_controls": failed,
            }
        )

    count = len(results)
    avg = round(total_score / count, 2) if count else 0.0
    return {
        "status": "ok",
        "module": 'fw_enterprise_ipv6_nud_rfc7048_rs_flood_neighbor_cache_fw_auditor',
        "title": 'Enterprise IPv6 NUD (RFC 7048) & Router-Solicitation Flood / Neighbor-Cache Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-nud-rfc7048-rs-flood-sec/audit")
async def api_audit_fwv118d(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 NUD (RFC 7048) & Router-Solicitation Flood / Neighbor-Cache Guard audit."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router on FastAPI app."""
    app.include_router(router)
