"""Enterprise BGP Route-Flap Dampening (RFC 2439 / RFC 7196) & MRAI Oscillation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ROUTE_FLAP_DAMPENING_RFC7196_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7196 (Making Route Flap Damping Usable)', 'RFC 2439 (BGP Route Flap Damping)', 'RIPE-580 (BGP Route Flap Damping Recommendations)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfd_uses_rfc7196_tuned_suppress_threshold_not_legacy_defaults', 'BGP Route-Flap Dampening uses RFC 7196 / RIPE-580 tuned suppress threshold (>= 6000) rather than aggressive legacy RFC 2439 defaults (2000)', 'CRITICAL', 25, 'Tune BGP dampening suppress threshold to >= 6000 (RFC 7196) so legitimate path-hunting does not prematurely blackhole prefixes.'), ('critical_dns_root_and_ixp_prefixes_exempt_from_dampening', 'Critical infrastructure prefixes (DNS root/TLD, RPKI/PKI, management, and IXP peering LANs) are exempted via route-map from RFD suppression', 'CRITICAL', 25, 'Apply a prefix-list/route-map exemption so critical infrastructure and peering prefixes are never dampened.'), ('mrai_advertisement_interval_configured_on_ebgp_sessions', 'eBGP Minimum Route Advertisement Interval (MRAI) is explicitly configured to bound update-churn storms without stalling convergence', 'HIGH', 20, 'Set explicit eBGP `advertisement-interval` timers on transit/peer sessions to pace route-churn bursts.'), ('rfd_disabled_on_ibgp_and_internal_route_reflector_sessions', 'Route-Flap Dampening is restricted strictly to external eBGP edge sessions and disabled on iBGP / route-reflector mesh sessions', 'HIGH', 15, 'Ensure BGP dampening applies only to eBGP edge peers and never suppresses internal iBGP convergence.'), ('suppressed_prefix_events_and_flap_storms_logged_to_siem', 'BGP RFD prefix-suppression events, reuse transitions, and high-churn peer alarms stream to SIEM/NOC', 'MEDIUM', 15, 'Enable BGP dampening event logging and export sustained route-flap counts to SIEM for peer-instability triage.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-edge-bgp-01', 'platform': 'iosxe-xr-junos-arista-frr-panos', 'cidr': '203.0.113.30/32', 'rfd_uses_rfc7196_tuned_suppress_threshold_not_legacy_defaults': True, 'critical_dns_root_and_ixp_prefixes_exempt_from_dampening': True, 'mrai_advertisement_interval_configured_on_ebgp_sessions': True, 'rfd_disabled_on_ibgp_and_internal_route_reflector_sessions': True, 'suppressed_prefix_events_and_flap_storms_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-route-flap-dampening-rfc7196-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_edge_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_route_flap_dampening_rfc7196_fw_auditor',
        "title": 'Enterprise BGP Route-Flap Dampening (RFC 2439 / RFC 7196) & MRAI Oscillation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-route-flap-dampening-rfc7196-sec/audit")
async def api_audit_fwv103c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Route-Flap Dampening (RFC 2439 / RFC 7196) & MRAI Oscillation Guard audit."""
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
