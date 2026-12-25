"""Enterprise BGP Graceful-Shutdown (GSHUT, RFC 8326) Community 65535:0 & Drain-Mode Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_GSHUT_RFC8326_DRAIN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8326 (Graceful BGP Session Shutdown - GRACEFUL_SHUTDOWN 65535:0)', 'RFC 8642 (Policy Behavior for Well-Known BGP Communities)', 'NANOG / MANRS Zero-Packet-Loss Maintenance Best Practices', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('inbound_gshut_65535_0_lowers_local_pref_to_zero_on_all_ebgp', 'All eBGP peering import policies honor well-known `GRACEFUL_SHUTDOWN` (`65535:0`) by lowering `LOCAL_PREF` to `0` so traffic drains cleanly before peer maintenance', 'CRITICAL', 25, 'Add an inbound eBGP policy clause matching well-known community `65535:0` (`graceful-shutdown`) and setting `LOCAL_PREF 0`.'), ('outbound_gshut_maintenance_drain_template_pre_staged_and_tested', 'Outbound maintenance drain policies (`bgp graceful-shutdown` / route-map tagging `65535:0`) are pre-staged and verified on every ISP/IXP/cloud edge router', 'CRITICAL', 25, 'Pre-stage and periodically test `GRACEFUL_SHUTDOWN` (`65535:0`) outbound drain templates before firewall or router upgrades.'), ('gshut_community_stripped_or_scoped_to_prevent_transit_leak', 'Route policies prevent unintended re-advertisement of `65535:0` beyond the intended maintenance scope or across unrelated transit peers', 'HIGH', 20, 'Scope `65535:0` tagging strictly to the draining eBGP neighbor and strip stale `65535:0` tags at non-draining redistribution boundaries.'), ('gshut_policy_preserves_rpki_rov_and_max_prefix_safety_gates', 'Inbound `GRACEFUL_SHUTDOWN` matching runs AFTER RPKI ROV invalid drops, bogon filters, and `max-prefix` enforcement so `65535:0` cannot bypass security filters', 'HIGH', 15, 'Place RPKI ROV, bogon, and prefix-list checks strictly ahead of `GRACEFUL_SHUTDOWN` `LOCAL_PREF` adjustments.'), ('gshut_drain_activations_and_prefix_shift_metrics_logged_siem', '`65535:0` prefix counts, drain start/end timestamps, and traffic shift telemetry stream to SIEM/NOC dashboards', 'MEDIUM', 15, 'Export BGP `GRACEFUL_SHUTDOWN` activation events and prefix-drain telemetry into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-gshut-01', 'platform': 'iosxe-xr-junos-arista-frr-panos-fortios', 'cidr': '198.51.100.201/32', 'inbound_gshut_65535_0_lowers_local_pref_to_zero_on_all_ebgp': True, 'outbound_gshut_maintenance_drain_template_pre_staged_and_tested': True, 'gshut_community_stripped_or_scoped_to_prevent_transit_leak': True, 'gshut_policy_preserves_rpki_rov_and_max_prefix_safety_gates': True, 'gshut_drain_activations_and_prefix_shift_metrics_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-gshut-rfc8326-drain-sec."""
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
        "module": 'fw_enterprise_bgp_gshut_rfc8326_graceful_shutdown_drain_fw_auditor',
        "title": 'Enterprise BGP Graceful-Shutdown (GSHUT, RFC 8326) Community 65535:0 & Drain-Mode Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-gshut-rfc8326-drain-sec/audit")
async def api_audit_fwv110b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Graceful-Shutdown (GSHUT, RFC 8326) Community 65535:0 & Drain-Mode Guard audit."""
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
