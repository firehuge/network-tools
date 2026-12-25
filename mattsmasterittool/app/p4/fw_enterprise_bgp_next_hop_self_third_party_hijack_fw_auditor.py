"""Enterprise BGP Next-Hop-Self, Third-Party Next-Hop Validation & Recursive-Lookup Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_NEXT_HOP_SELF_THIRD_PARTY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7454 (BGP Operations and Security Section 6 & 9)', 'RFC 4271 (Border Gateway Protocol 4 NEXT_HOP Validation)', 'RFC 8212 (Default EBGP Route Propagation Behavior)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('next_hop_self_enforced_toward_ibgp_and_route_reflectors', 'Border eBGP routers set `next-hop-self` toward iBGP peers and Route Reflectors so external transit/IXP peering subnets never need IGP redistribution', 'CRITICAL', 25, 'Configure `neighbor <ibgp> next-hop-self` on all eBGP border routers and keep external peering LANs passive/isolated.'), ('third_party_next_hop_rejected_on_ixp_and_untrusted_ebgp_peers', "Inbound eBGP policies on shared IXP LANs reject third-party `NEXT_HOP` addresses that do not match the advertising peer's own IP (except authorized Route Servers)", 'CRITICAL', 25, 'Enforce strict inbound `NEXT_HOP == peer IP` checks on shared IXP peering sessions (allowing third-party only for verified IXP Route Servers).'), ('ebgp_next_hop_restricted_to_directly_connected_peering_subnet', 'Single-hop eBGP sessions enforce directly-connected next-hop verification and reject recursive next-hop resolution via default or unrelated routes', 'HIGH', 20, 'Disable unsafe recursive resolution for single-hop eBGP next-hops and require exact connected peering-subnet adjacency.'), ('bogon_and_self_next_hop_prefixes_dropped_at_bgp_edge', 'Inbound BGP updates carrying RFC 1918, loopback, link-local, or local-router IPs in `NEXT_HOP` are immediately rejected', 'HIGH', 15, 'Block bogon/Martian and self-addressed `NEXT_HOP` attributes in inbound eBGP route-maps/policies.'), ('unexpected_next_hop_changes_and_rejections_streamed_siem', 'Rejected third-party next-hops, sudden IXP next-hop shifts, and recursive next-hop resolution failures stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export BGP next-hop validation failures and unexpected peer next-hop transitions to SIEM/BMP collectors.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'ixp-border-bgp-01', 'platform': 'iosxe-xr-junos-arista-frr-panos', 'cidr': '198.51.100.171/32', 'next_hop_self_enforced_toward_ibgp_and_route_reflectors': True, 'third_party_next_hop_rejected_on_ixp_and_untrusted_ebgp_peers': True, 'ebgp_next_hop_restricted_to_directly_connected_peering_subnet': True, 'bogon_and_self_next_hop_prefixes_dropped_at_bgp_edge': True, 'unexpected_next_hop_changes_and_rejections_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-next-hop-self-third-party-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_border_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_next_hop_self_third_party_hijack_fw_auditor',
        "title": 'Enterprise BGP Next-Hop-Self, Third-Party Next-Hop Validation & Recursive-Lookup Hijack Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-next-hop-self-third-party-sec/audit")
async def api_audit_fwv107b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Next-Hop-Self, Third-Party Next-Hop Validation & Recursive-Lookup Hijack Guard audit."""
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
