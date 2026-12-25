"""Enterprise BGP MED (RFC 4451) Deterministic-Comparison, Oscillation-Prevention & Inbound-Reset Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_MED_RFC4451_DETERMINISTIC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4451 (BGP MULTI_EXIT_DISC)', 'RFC 3345 (BGP Persistent Route Oscillation)', 'RFC 4271 (BGP-4)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bgp_deterministic_med_enabled_across_all_as_routers', 'Consistent `bgp deterministic-med` is enabled across every BGP speaker in the AS so route selection never depends on arbitrary peer arrival order', 'CRITICAL', 25, 'Enable `bgp deterministic-med` uniformly across all core and border BGP routers to eliminate order-dependent best-path churn.'), ('untrusted_ebgp_inbound_med_reset_or_clamped_at_edge', 'Untrusted external eBGP sessions reset or clamp inbound MED values to 0 unless a bilateral multi-homed peering agreement explicitly uses MED', 'CRITICAL', 25, 'Apply inbound route-maps resetting untrusted eBGP MED to 0 so external peers cannot manipulate internal hot-potato exit paths.'), ('always_compare_med_and_missing_as_worst_aligned_to_prevent_loops', '`bgp always-compare-med` and `bgp bestpath med missing-as-worst` are aligned consistently across all Route Reflectors and border routers to prevent RFC 3345 persistent oscillation', 'HIGH', 20, 'Standardize MED comparison knobs identically across all iBGP routers and Route Reflectors to prevent persistent route oscillation.'), ('igp_metric_to_med_redistribution_bounded_against_churn', 'Outbound MED derived from dynamic IGP metrics is damped or quantized into discrete tiers so minor internal IGP flaps do not churn external eBGP tables', 'HIGH', 15, 'Quantize or damp dynamic IGP-to-MED advertisement so transient internal link flaps do not destabilize external peering.'), ('bgp_med_oscillation_and_bestpath_churn_alerts_streamed_to_siem', 'Rapid best-path MED oscillation and unexpected inbound MED anomalies stream alerts to SIEM/BMP collectors', 'MEDIUM', 15, 'Monitor BMP best-path churn metrics and alert SIEM on persistent MED-driven route oscillation.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-bgp-med-border-01', 'platform': 'iosxr-junos-arista-frr-bgp', 'cidr': '203.0.113.203/32', 'bgp_deterministic_med_enabled_across_all_as_routers': True, 'untrusted_ebgp_inbound_med_reset_or_clamped_at_edge': True, 'always_compare_med_and_missing_as_worst_aligned_to_prevent_loops': True, 'igp_metric_to_med_redistribution_bounded_against_churn': True, 'bgp_med_oscillation_and_bestpath_churn_alerts_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-med-rfc4451-deterministic-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_borders') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_med_rfc4451_deterministic_oscillation_fw_auditor',
        "title": 'Enterprise BGP MED (RFC 4451) Deterministic-Comparison, Oscillation-Prevention & Inbound-Reset Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-med-rfc4451-deterministic-sec/audit")
async def api_audit_fwv101c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP MED (RFC 4451) Deterministic-Comparison, Oscillation-Prevention & Inbound-Reset Guard audit."""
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
