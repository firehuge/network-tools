"""Enterprise IPv6 Neighbor Discovery (ND) Cache Exhaustion (RFC 6583) & DAD-DoS Protection Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_ND_CACHE_EXHAUSTION_RFC6583_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6583 (Operational Neighbor Discovery Problems)', 'RFC 6164 (Using 127-Bit IPv6 Prefixes on Inter-Router Links)', 'RFC 4861 (Neighbor Discovery for IPv6)', 'NIST SP 800-119 (Guidelines for the Secure Deployment of IPv6)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('p2p_inter_router_links_use_rfc6164_slash127_prefixes', 'Point-to-point inter-router IPv6 links use `/127` prefixes (RFC 6164) instead of `/64` to eliminate ping-pong and ND cache-exhaustion scans', 'CRITICAL', 25, 'Renumber point-to-point IPv6 router links to `/127` per RFC 6164 (or disable ND gleaning on unused addresses).'), ('per_interface_ipv6_nd_cache_limit_and_incomplete_cap_enforced', 'Every IPv6 L3 interface enforces strict per-interface ND cache limits and caps INCOMPLETE neighbor entries to prevent router TCAM/CPU exhaustion', 'CRITICAL', 25, 'Configure `ipv6 nd cache interface-limit` and cap incomplete ND resolution queues on all external and campus SVIs.'), ('unused_dmz_and_external_v6_space_null_routed_or_acl_filtered', 'External `/64` DMZ interfaces filter inbound traffic to only active host addresses (or null-route unassigned space) so scanners cannot trigger ND resolution', 'HIGH', 20, 'Apply ingress ACLs allowing only active IPv6 host addresses on public `/64` DMZ segments per RFC 6583.'), ('nd_resolution_queue_prioritizes_existing_active_neighbors', 'Router ND implementation prioritizes refreshing active REACHABLE/STALE neighbors ahead of new unverified INCOMPLETE glean requests', 'HIGH', 15, 'Enable ND queue prioritization and short INCOMPLETE lifetimes so scanning floods cannot evict legitimate neighbors.'), ('nd_cache_high_water_and_glean_drop_alerts_streamed_siem', 'IPv6 ND cache utilization > 75% warnings and ND glean rate-limit drops stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export IPv6 ND table-full warnings and glean-drop counters to SIEM for early IPv6 scanning DoS detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-v6-gw-01', 'platform': 'iosxe-xr-junos-arista-panos-fortios', 'cidr': '2001:db8:105::1/128', 'p2p_inter_router_links_use_rfc6164_slash127_prefixes': True, 'per_interface_ipv6_nd_cache_limit_and_incomplete_cap_enforced': True, 'unused_dmz_and_external_v6_space_null_routed_or_acl_filtered': True, 'nd_resolution_queue_prioritizes_existing_active_neighbors': True, 'nd_cache_high_water_and_glean_drop_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-nd-cache-exhaustion-rfc6583-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_nd_cache_exhaustion_rfc6583_fw_auditor',
        "title": 'Enterprise IPv6 Neighbor Discovery (ND) Cache Exhaustion (RFC 6583) & DAD-DoS Protection Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-nd-cache-exhaustion-rfc6583-sec/audit")
async def api_audit_fwv105b(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 Neighbor Discovery (ND) Cache Exhaustion (RFC 6583) & DAD-DoS Protection Guard audit."""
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
