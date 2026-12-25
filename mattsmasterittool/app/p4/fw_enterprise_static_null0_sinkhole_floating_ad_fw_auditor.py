"""Enterprise IPv4/IPv6 Static Null0 Summary-Sinkhole & Floating-Static Administrative-Distance Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_STATIC_NULL0_SINKHOLE_FLOATING_AD_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4632 (Classless Inter-domain Routing CIDR Aggregation)', 'RFC 1812 (IPv4 Router Requirements - Loop Prevention)', 'CIS Router & Firewall Routing Integrity Benchmark', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('summary_aggregates_paired_with_null0_discard_routes', 'Every BGP/IGP summary aggregate block is paired with a local Null0/discard route so unassigned sub-prefixes cannot loop back to default gateways', 'CRITICAL', 25, 'Install explicit `Null0`/`discard` anchor routes for every announced summary aggregate to prevent default-route ping-pong loops.'), ('floating_static_routes_use_ad_higher_than_dynamic_igp_bgp', 'Backup floating static routes use Administrative Distance strictly higher than primary OSPF/IS-IS/eBGP (e.g., AD >= 200-250) with IP-SLA/BFD object tracking', 'CRITICAL', 25, 'Audit all static routes and ensure backup paths carry higher AD than dynamic routing plus active BFD/SLA tracking.'), ('no_untracked_static_exit_interface_routes_on_broadcast_lan', 'Static routes on multi-access Ethernet segments specify an explicit next-hop IP rather than bare exit-interface (preventing Proxy-ARP cache exhaustion)', 'HIGH', 20, 'Replace bare egress-interface static routes on Ethernet segments with explicit next-hop IP addresses.'), ('null0_sinkhole_routes_disable_icmp_unreachable_generation', 'Null0/discard summary routes enforce `no ip unreachables` so scans against unassigned internal space do not trigger router CPU punt storms', 'HIGH', 15, 'Disable ICMP unreachable generation on Null0/discard interfaces (`interface Null0; no ip unreachables`).'), ('static_route_changes_and_floating_failovers_logged_siem', 'Tracked floating-static failover activations, Null0 drop spikes, and unauthorized static-route config diffs stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export track-object state transitions and static-route configuration diffs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-core-agg-01', 'platform': 'iosxe-xr-nxos-junos-arista-panos-fortios', 'cidr': '192.0.2.181/32', 'summary_aggregates_paired_with_null0_discard_routes': True, 'floating_static_routes_use_ad_higher_than_dynamic_igp_bgp': True, 'no_untracked_static_exit_interface_routes_on_broadcast_lan': True, 'null0_sinkhole_routes_disable_icmp_unreachable_generation': True, 'static_route_changes_and_floating_failovers_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for static-null0-sinkhole-floating-ad-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('core_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_static_null0_sinkhole_floating_ad_fw_auditor',
        "title": 'Enterprise IPv4/IPv6 Static Null0 Summary-Sinkhole & Floating-Static Administrative-Distance Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/static-null0-sinkhole-floating-ad-sec/audit")
async def api_audit_fwv108a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv4/IPv6 Static Null0 Summary-Sinkhole & Floating-Static Administrative-Distance Guard audit."""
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
