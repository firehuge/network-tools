"""Enterprise BGP Outbound Route Filtering (ORF, RFC 5291) & Enhanced Route-Refresh (RFC 7313) Churn-DoS Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ORF_RFC5291_ROUTE_REFRESH_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5291 (BGP ORF)', 'RFC 5292 (Address-Prefix ORF)', 'RFC 7313 (Enhanced Route Refresh)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('orf_receive_capability_restricted_and_bounded_per_peer', 'BGP ORF receive-mode is disabled on untrusted eBGP peers or strictly bounded by max-ORF-entry caps so a peer cannot exhaust router memory with massive prefix-filter lists', 'CRITICAL', 25, 'Disable ORF receive-mode on untrusted eBGP sessions, or cap maximum ORF filter entries per peer.'), ('route_refresh_request_rate_limiting_blocks_cpu_churn_dos', 'Inbound BGP Route-Refresh (RFC 2918 / RFC 7313) requests are rate-limited per peer so a compromised neighbor cannot trigger continuous full-table re-advertisement CPU storms', 'CRITICAL', 25, 'Configure per-peer Route-Refresh rate-limiting and minimum refresh intervals on all eBGP/iBGP border routers.'), ('enhanced_route_refresh_borr_eorr_stale_timer_enforced', 'RFC 7313 Enhanced Route Refresh enforces bounded BoRR/EoRR stale-route cleanup timers so stale or hijacked prefixes never linger indefinitely', 'HIGH', 20, 'Enable RFC 7313 Enhanced Route Refresh with finite stale-path purge timers on every supported BGP neighbor.'), ('bgp_session_auth_and_inbound_soft_reconfig_memory_capped', 'BGP peers using Route-Refresh authenticate via TCP-AO/MD5 and avoid unbounded `soft-reconfiguration inbound` RIB duplication', 'HIGH', 15, 'Use authenticated Route-Refresh instead of unbounded `soft-reconfiguration inbound` to prevent Adj-RIB-In memory exhaustion.'), ('excessive_route_refresh_and_orf_rejections_logged_to_siem', 'Sustained Route-Refresh storms, BoRR/EoRR timeout aborts, and ORF entry-limit rejections stream alerts to SIEM', 'MEDIUM', 15, 'Forward BGP Route-Refresh rate-limit hits and ORF violation events into SIEM for routing-plane DoS visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-bgp-edge-orf-01', 'platform': 'iosxr-junos-frr-arista-bgp', 'cidr': '203.0.113.242/32', 'orf_receive_capability_restricted_and_bounded_per_peer': True, 'route_refresh_request_rate_limiting_blocks_cpu_churn_dos': True, 'enhanced_route_refresh_borr_eorr_stale_timer_enforced': True, 'bgp_session_auth_and_inbound_soft_reconfig_memory_capped': True, 'excessive_route_refresh_and_orf_rejections_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-orf-rfc5291-route-refresh-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_edges') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_orf_rfc5291_route_refresh_dos_fw_auditor',
        "title": 'Enterprise BGP Outbound Route Filtering (ORF, RFC 5291) & Enhanced Route-Refresh (RFC 7313) Churn-DoS Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-orf-rfc5291-route-refresh-sec/audit")
async def api_audit_fwv99c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Outbound Route Filtering (ORF, RFC 5291) & Enhanced Route-Refresh (RFC 7313) Churn-DoS Guard audit."""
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
