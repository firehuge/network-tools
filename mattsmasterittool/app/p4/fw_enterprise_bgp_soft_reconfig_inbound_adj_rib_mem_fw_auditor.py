"""Enterprise BGP soft-reconfiguration inbound Memory-Exhaustion vs. RFC 2918 Route-Refresh Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_SOFT_RECONFIG_RIB_MEM_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2918 (Route Refresh Capability for BGP-4)', 'RFC 7313 (Enhanced Route Refresh Capability for BGP-4 - BoRR/EoRR)', 'RFC 7854 (BGP Monitoring Protocol - BMP Pre-Policy Adj-RIB-In Telemetry)', 'NIST SP 800-53 SC-5 / CP-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('soft_reconfiguration_inbound_removed_on_full_table_ebgp_peers', '`neighbor soft-reconfiguration inbound` is removed on full-table Internet/IXP eBGP peers that support `RFC 2918` Route-Refresh, avoiding 2x–3x Adj-RIB-In RAM exhaustion', 'CRITICAL', 25, 'Remove `soft-reconfiguration inbound` on full-table peers supporting `RFC 2918` Route-Refresh (use `BMP` if pre-policy visibility is needed).'), ('rfc2918_and_rfc7313_enhanced_route_refresh_negotiated_on_peers', 'All eBGP and iBGP speakers negotiate `RFC 2918` Route-Refresh and `RFC 7313` Enhanced Route-Refresh (`BoRR`/`EoRR`) for zero-drop inbound policy reloads', 'CRITICAL', 25, 'Verify `RFC 2918` / `RFC 7313` Enhanced Route-Refresh capability negotiation across all BGP peers.'), ('pre_policy_rib_visibility_offloaded_to_bmp_rfc7854_not_router_ram', 'Pre-policy Adj-RIB-In visibility for security/RPKI auditing is streamed off-box via `BMP` (`RFC 7854`) instead of storing duplicate unfiltered tables in router DRAM', 'HIGH', 20, 'Use off-box `BMP` (`RFC 7854`) collectors for pre-policy route inspection instead of `soft-reconfiguration inbound`.'), ('bgp_rib_memory_headroom_and_max_prefix_limits_protect_control_plane', 'Routers maintain >= 35% free control-plane DRAM headroom under full-table convergence with strict `maximum-prefix` ceilings per peer', 'HIGH', 15, 'Audit router DRAM headroom and enforce per-peer `maximum-prefix` limits across all BGP sessions.'), ('bgp_memory_high_watermark_and_route_refresh_storms_alerted_siem', 'BGP control-plane DRAM >75% warnings and abnormal `Route-Refresh` message bursts stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Monitor BGP process DRAM usage and `Route-Refresh` rates in SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-rib-01', 'platform': 'iosxe-iosxr-nxos-junos-arista-frr-panos-fortios', 'cidr': '192.0.2.314/32', 'soft_reconfiguration_inbound_removed_on_full_table_ebgp_peers': True, 'rfc2918_and_rfc7313_enhanced_route_refresh_negotiated_on_peers': True, 'pre_policy_rib_visibility_offloaded_to_bmp_rfc7854_not_router_ram': True, 'bgp_rib_memory_headroom_and_max_prefix_limits_protect_control_plane': True, 'bgp_memory_high_watermark_and_route_refresh_storms_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-soft-reconfig-rib-mem-sec."""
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
        "module": 'fw_enterprise_bgp_soft_reconfig_inbound_adj_rib_mem_fw_auditor',
        "title": 'Enterprise BGP soft-reconfiguration inbound Memory-Exhaustion vs. RFC 2918 Route-Refresh Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-soft-reconfig-rib-mem-sec/audit")
async def api_audit_fwv121d(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP soft-reconfiguration inbound Memory-Exhaustion vs. RFC 2918 Route-Refresh Guard audit."""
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
