"""Enterprise BGP Unequal-Cost Multipath (UCMP) & Link-Bandwidth Extended Community Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_UCMP_LINK_BANDWIDTH_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['draft-ietf-idr-link-bandwidth (BGP Link Bandwidth Extended Community)', 'RFC 4360 (BGP Extended Communities Attribute)', 'RFC 7454 (BGP Operations and Security)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('inbound_ebgp_strips_untrusted_link_bandwidth_ext_communities', 'Inbound eBGP policies strip non-transitive/transitive Link-Bandwidth Extended Communities (`0x4004`/`0x0004`) from untrusted external peers', 'CRITICAL', 25, 'Strip untrusted BGP Link-Bandwidth extended communities on inbound eBGP edge policies so external peers cannot skew internal UCMP traffic.'), ('ucmp_weight_ratios_bounded_against_single_path_starvation', 'BGP UCMP weight calculation enforces min/max bandwidth bounds so a spoofed or zero-bandwidth attribute cannot drain or overload a single transit link', 'CRITICAL', 25, 'Enforce deterministic min/max Link-Bandwidth bounds and fallback to standard ECMP if bandwidth attributes are missing or out-of-range.'), ('link_bandwidth_community_scoped_strictly_inside_autonomous_domain', 'Outbound eBGP policies strip internal Link-Bandwidth extended communities so internal WAN circuit capacities never leak to external networks', 'HIGH', 20, 'Strip internal Link-Bandwidth extended communities on all outbound eBGP advertisements to hide internal topology capacity.'), ('dmz_link_bw_and_maximum_paths_limits_aligned_with_fib_tcam', 'BGP `maximum-paths` and UCMP weighted-ECMP group sizes are bounded to stay well within hardware FIB/ECMP TCAM limits', 'HIGH', 15, 'Cap `maximum-paths` and UCMP hardware ECMP group expansion to match platform ASIC FIB/TCAM capacity.'), ('ucmp_weight_shifts_and_fib_ecmp_exhaustion_alerts_streamed_siem', 'Sudden UCMP traffic-weight skews, stripped external Link-Bandwidth attempts, and FIB ECMP-group exhaustion warnings stream to SIEM/NMS', 'MEDIUM', 15, 'Stream BGP UCMP weight-change logs and hardware FIB ECMP-table utilization telemetry to SIEM/NMS.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-ucmp-core-01', 'platform': 'iosxe-xr-junos-arista-frr', 'cidr': '203.0.113.151/32', 'inbound_ebgp_strips_untrusted_link_bandwidth_ext_communities': True, 'ucmp_weight_ratios_bounded_against_single_path_starvation': True, 'link_bandwidth_community_scoped_strictly_inside_autonomous_domain': True, 'dmz_link_bw_and_maximum_paths_limits_aligned_with_fib_tcam': True, 'ucmp_weight_shifts_and_fib_ecmp_exhaustion_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-ucmp-link-bandwidth-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ucmp_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_ucmp_link_bandwidth_rfc7911_fw_auditor',
        "title": 'Enterprise BGP Unequal-Cost Multipath (UCMP) & Link-Bandwidth Extended Community Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-ucmp-link-bandwidth-sec/audit")
async def api_audit_fwv105d(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Unequal-Cost Multipath (UCMP) & Link-Bandwidth Extended Community Guard audit."""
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
