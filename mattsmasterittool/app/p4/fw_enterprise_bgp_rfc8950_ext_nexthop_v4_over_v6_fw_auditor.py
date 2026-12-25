"""Enterprise BGP Extended Next-Hop Encoding (RFC 8950) & Unnumbered Dual-Stack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_RFC8950_EXT_NEXTHOP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8950 (Advertising IPv4 Network Layer Reachability Information with an IPv6 Next Hop)', 'RFC 5549 (Legacy Extended Next Hop Encoding - Obsoleted by RFC 8950)', 'RFC 4861 (IPv6 Neighbor Discovery / Link-Local Unnumbered Peering)', 'NIST SP 800-119 (Guidelines for the Secure Deployment of IPv6)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfc8950_capability_scoped_strictly_to_authorized_fabric_peers', 'BGP Extended Next-Hop capability (`RFC 8950` / code 5) is enabled strictly on authorized IPv6-only fabric/spine-leaf peers and disabled on untrusted external eBGP sessions', 'CRITICAL', 25, 'Scope `capability extended-nexthop` strictly to approved internal IPv6-only fabric peer-groups and disable it on external ISP links.'), ('ipv6_link_local_ra_interval_and_ra_guard_protect_unnumbered_peers', 'Unnumbered BGP-over-IPv6-LL peering links enforce RA-Guard / point-to-point interface filters so rogue Router Advertisements cannot hijack IPv6 link-local next-hops', 'CRITICAL', 25, 'Enable IPv6 RA-Guard and restrict router-to-router unnumbered BGP links to dedicated P2P VLANs/ports.'), ('ipv4_over_ipv6_next_hop_icmp_source_and_urpf_verified_in_hardware', 'Data-plane ASICs enforce IPv4-over-IPv6 next-hop forwarding, valid ICMPv4 TTL-exceeded loopback source IPs, and strict uRPF without silent packet drops', 'HIGH', 20, 'Verify hardware FIB support for RFC 8950 IPv4-over-IPv6 next-hops and configure a dedicated IPv4 loopback for ICMP error generation.'), ('bgp_tcp_ao_or_gtsm_protects_ipv6_link_local_unnumbered_sessions', 'All RFC 8950 IPv6 link-local BGP sessions enforce GTSM (`ttl-security hops 1`) and TCP-AO / cryptographic authentication', 'HIGH', 15, 'Apply GTSM (`ttl-security hops 1`) and TCP-AO authentication to every unnumbered RFC 8950 BGP session.'), ('rfc8950_nexthop_resolution_failures_and_ra_anomalies_logged_siem', 'Unresolved IPv6 next-hop RIB errors, rogue RA drops, and capability negotiation resets stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export RFC 8950 BGP capability resets and IPv6 link-local neighbor-discovery anomalies into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'spine-bgp-8950-01', 'platform': 'frr-arista-junos-nxos-iosxe-xr-vyos', 'cidr': '2001:db8:222::1/128', 'rfc8950_capability_scoped_strictly_to_authorized_fabric_peers': True, 'ipv6_link_local_ra_interval_and_ra_guard_protect_unnumbered_peers': True, 'ipv4_over_ipv6_next_hop_icmp_source_and_urpf_verified_in_hardware': True, 'bgp_tcp_ao_or_gtsm_protects_ipv6_link_local_unnumbered_sessions': True, 'rfc8950_nexthop_resolution_failures_and_ra_anomalies_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-rfc8950-ext-nexthop-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_dualstack_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_rfc8950_ext_nexthop_v4_over_v6_fw_auditor',
        "title": 'Enterprise BGP Extended Next-Hop Encoding (RFC 8950) & Unnumbered Dual-Stack Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-rfc8950-ext-nexthop-sec/audit")
async def api_audit_fwv112a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Extended Next-Hop Encoding (RFC 8950) & Unnumbered Dual-Stack Guard audit."""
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
