"""Enterprise BGP Route-Reflector (RFC 4456), Confederation (RFC 5065) & Private-ASN (RFC 6996) Leakage Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_RR_RFC4456_CONFEDERATION_ASN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4456 (BGP Route Reflection)', 'RFC 5065 (BGP Confederations)', 'RFC 6996 (Private-Use ASNs)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ebgp_borders_strip_private_asns_and_confederation_sub_as', 'eBGP edge routers strip Private-Use ASNs (64512-65534 and 4200000000-4294967294) and RFC 5065 AS_CONFED_SEQUENCE segments before external announcement', 'CRITICAL', 25, 'Configure `remove-private-as` and verify RFC 5065 confederation sub-AS stripping on every external eBGP peering session.'), ('rr_cluster_id_and_originator_id_loop_prevention_enforced', 'Route Reflectors enforce RFC 4456 CLUSTER_LIST and ORIGINATOR_ID loop-prevention checks and reject externally injected RR attributes', 'CRITICAL', 25, 'Keep ORIGINATOR_ID and CLUSTER_LIST loop detection enabled and strip non-transitive RR attributes at every eBGP boundary.'), ('rr_does_not_overwrite_next_hop_or_bypass_igp_forwarding_plane', 'Control-plane Route Reflectors preserve client NEXT_HOP attributes without silently inserting themselves into the forwarding path', 'HIGH', 20, 'Avoid `next-hop-self all` on pure control-plane Route Reflectors so reflected prefixes do not create asymmetric traffic blackholes.'), ('ibgp_rr_sessions_protected_with_tcp_ao_or_md5_and_prefix_limits', 'All iBGP Route-Reflector client and inter-cluster sessions use TCP-AO/MD5 authentication and per-client max-prefix limits', 'HIGH', 15, 'Authenticate every RR client session with TCP-AO (RFC 5925) or strong MD5 keys and cap max-prefix counts per client.'), ('rr_cluster_loop_drops_and_private_asn_leaks_alerted_to_siem', 'CLUSTER_LIST loop discards, rogue ORIGINATOR_ID rejections, and leaked private-ASN alerts stream into SIEM/BMP monitoring', 'MEDIUM', 15, 'Stream BGP RR attribute-rejection logs and BMP private-ASN leak alerts to SIEM for continuous routing-plane hygiene.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgp-rr-cluster-01', 'platform': 'iosxr-junos-frr-arista-rr', 'cidr': '198.51.100.221/32', 'ebgp_borders_strip_private_asns_and_confederation_sub_as': True, 'rr_cluster_id_and_originator_id_loop_prevention_enforced': True, 'rr_does_not_overwrite_next_hop_or_bypass_igp_forwarding_plane': True, 'ibgp_rr_sessions_protected_with_tcp_ao_or_md5_and_prefix_limits': True, 'rr_cluster_loop_drops_and_private_asn_leaks_alerted_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-rr-rfc4456-confederation-asn-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_reflectors') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_rr_rfc4456_confederation_private_asn_fw_auditor',
        "title": 'Enterprise BGP Route-Reflector (RFC 4456), Confederation (RFC 5065) & Private-ASN (RFC 6996) Leakage Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-rr-rfc4456-confederation-asn-sec/audit")
async def api_audit_fwv97b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Route-Reflector (RFC 4456), Confederation (RFC 5065) & Private-ASN (RFC 6996) Leakage Guard audit."""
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
