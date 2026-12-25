"""Enterprise BGP Only-to-Customer (OTC, RFC 9234) Route-Leak Prevention & Peer-Lock Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_OTC_RFC9234_ROUTE_LEAK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9234 (Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages - OTC Attribute 35)', 'RFC 7908 (Problem Definition and Classification of BGP Route Leaks)', 'MANRS (Mutually Agreed Norms for Routing Security)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bgp_role_capability_and_otc_attribute_35_enabled_on_ebgp', 'All eBGP sessions negotiate RFC 9234 BGP Roles (`Provider`, `Customer`, `Peer`, `RS`, `RS-Client`) and automatically set/verify the `Only-to-Customer` (`OTC`, Attribute 35) attribute', 'CRITICAL', 25, 'Enable RFC 9234 BGP Role negotiation and automatic `OTC` attribute tagging/verification on all eBGP neighbors.'), ('inbound_routes_with_otc_from_customers_or_peers_rejected', 'Inbound eBGP policies drop any route received from a Customer that already carries an `OTC` attribute, or from a Peer whose `OTC` does not match the peer ASN', 'CRITICAL', 25, 'Enforce RFC 9234 ingress `OTC` validation to drop leaked provider/peer routes advertised back by customers or lateral peers.'), ('outbound_otc_tagged_routes_blocked_from_provider_and_peer_export', 'Outbound eBGP export policies never re-advertise routes carrying an `OTC` attribute to Providers, lateral Peers, or Route Servers', 'HIGH', 20, 'Enforce RFC 9234 egress `OTC` filtering so routes learned from one upstream/peer are never leaked to another.'), ('peer_lock_as_path_filters_block_tier1_transit_via_customers', 'Legacy eBGP peers lacking RFC 9234 support enforce explicit Peer-Lock AS-Path filters blocking Tier-1/transit-free ASNs from being learned via customer or lateral-peer sessions', 'HIGH', 15, 'Apply Peer-Lock AS-Path ingress filters on non-RFC-9234 customer/peer sessions to block transit-free ASN leaks.'), ('bgp_role_mismatch_and_otc_route_leak_drops_logged_siem', 'BGP Role OPEN mismatches (`Notification 2/11`) and `OTC` route-leak drop counters stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export RFC 9234 `OTC` route-leak drops and BGP Role mismatch notifications into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-otc-01', 'platform': 'iosxe-xr-junos-arista-frr-bird-panos', 'cidr': '198.51.100.212/32', 'bgp_role_capability_and_otc_attribute_35_enabled_on_ebgp': True, 'inbound_routes_with_otc_from_customers_or_peers_rejected': True, 'outbound_otc_tagged_routes_blocked_from_provider_and_peer_export': True, 'peer_lock_as_path_filters_block_tier1_transit_via_customers': True, 'bgp_role_mismatch_and_otc_route_leak_drops_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-otc-rfc9234-route-leak-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_peering_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_otc_rfc9234_route_leak_peerlock_fw_auditor',
        "title": 'Enterprise BGP Only-to-Customer (OTC, RFC 9234) Route-Leak Prevention & Peer-Lock Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-otc-rfc9234-route-leak-sec/audit")
async def api_audit_fwv111b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Only-to-Customer (OTC, RFC 9234) Route-Leak Prevention & Peer-Lock Guard audit."""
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
