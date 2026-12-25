"""Enterprise BGP Next-Hop Tracking (NHT) & Fast-External-Fallover Recursive-Lookup Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_NHT_FAST_FALLOVER_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4271 (A Border Gateway Protocol 4 - Next-Hop Reachability & Session Lifecycle)', 'RFC 5880 / RFC 5882 (BFD Integration with BGP Next-Hop Tracking)', 'BCP / Vendor BGP Selective Next-Hop Tracking (NHT) Route-Map Guidance', 'NIST SP 800-53 CP-10 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bgp_nexthop_trigger_enabled_with_bounded_delay_dampening', 'All BGP speakers enable event-driven `bgp nexthop trigger` (`NHT`) with bounded trigger delay (`1-5s`) so IGP next-hop loss converges cleanly without CPU churn during link flaps', 'CRITICAL', 25, 'Enable `bgp nexthop trigger enable` with conservative `trigger delay` dampening across all iBGP/eBGP routers.'), ('selective_nht_route_map_blocks_default_route_false_recursion', 'Selective BGP Next-Hop Tracking (`bgp nexthop route-map`) restricts iBGP next-hop resolution strictly to explicit `/32` or `/128` loopback routes, preventing false recursion via `0.0.0.0/0`', 'CRITICAL', 25, 'Bind a prefix-list route-map to `bgp nexthop` allowing only `/32` (`/128`) IGP loopback prefixes for next-hop resolution.'), ('bgp_fast_external_fallover_and_carrier_delay_aligned_on_ebgp', 'Directly connected eBGP links align `bgp fast-external-fallover` with interface `carrier-delay` / BFD so physical-layer micro-bounces do not drop full Internet routing tables', 'HIGH', 20, 'Align eBGP `fast-external-fallover` with physical `carrier-delay` and BFD timers on all WAN uplinks.'), ('ibgp_peer_loopbacks_isolated_from_bgp_self_recursion', 'iBGP peer loopback prefixes are carried solely in OSPF/IS-IS (never redistributed back into BGP) to eliminate recursive next-hop oscillation loops', 'HIGH', 15, 'Keep iBGP peer `/32` and `/128` loopbacks strictly inside the IGP and filter them from BGP announcements.'), ('nht_next_hop_invalidation_and_fallover_flaps_streamed_siem', 'BGP Next-Hop Tracking invalidation events, default-route recursion attempts, and eBGP fast-fallover resets stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward BGP NHT invalidation and fast-fallover events via syslog/BMP to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgp-nht-01', 'platform': 'iosxe-iosxr-nxos-junos-arista-frr-panos-fortios', 'cidr': '192.0.2.291/32', 'bgp_nexthop_trigger_enabled_with_bounded_delay_dampening': True, 'selective_nht_route_map_blocks_default_route_false_recursion': True, 'bgp_fast_external_fallover_and_carrier_delay_aligned_on_ebgp': True, 'ibgp_peer_loopbacks_isolated_from_bgp_self_recursion': True, 'nht_next_hop_invalidation_and_fallover_flaps_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-nht-fast-fallover-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_core_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_nexthop_tracking_fast_fallover_flap_fw_auditor',
        "title": 'Enterprise BGP Next-Hop Tracking (NHT) & Fast-External-Fallover Recursive-Lookup Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-nht-fast-fallover-sec/audit")
async def api_audit_fwv119a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Next-Hop Tracking (NHT) & Fast-External-Fallover Recursive-Lookup Guard audit."""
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
