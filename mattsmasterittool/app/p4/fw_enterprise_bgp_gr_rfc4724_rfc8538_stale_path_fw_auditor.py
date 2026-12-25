"""Enterprise BGP Graceful-Restart (RFC 4724 / RFC 8538) Stale-Path Retention & Notification-Abuse Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_GR_RFC4724_RFC8538_STALE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4724 (BGP Graceful Restart)', 'RFC 8538 (BGP GR Notification Support)', 'RFC 4271 (BGP-4)', 'NIST SP 800-53 SC-5 / CP-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('gr_restart_and_stale_path_timers_bounded_against_blackhole', 'BGP Graceful-Restart restart-time (<= 120s) and stale-path timer (<= 360s) are strictly bounded so a dead or hijacked peer cannot trap stale routes indefinitely', 'CRITICAL', 25, 'Cap `restart-time <= 120` and `stalepath-time <= 360` on all BGP Graceful-Restart helpers and speakers.'), ('rfc8538_notification_gr_hard_reset_honored_on_security_shutdown', 'RFC 8538 Graceful-Restart Notification support honors immediate Hard-Reset (Cease/9) so security-triggered session teardowns purge stale routes immediately', 'CRITICAL', 25, 'Enable RFC 8538 Hard-Reset handling so administrative or security-policy BGP shutdowns never leave stale forwarding paths active.'), ('untrusted_ebgp_peers_restricted_to_helper_only_or_disabled', 'Untrusted external eBGP peers cannot abuse extended Graceful-Restart timers or hold stale RPKI-invalid prefixes across repeated flaps', 'HIGH', 20, 'Restrict untrusted eBGP sessions to tight helper-mode caps or disable GR where rapid failover via BFD is required.'), ('eor_end_of_rib_marker_enforced_before_stale_purge_completion', 'End-of-RIB (EoR) markers are required per AFI/SAFI before clearing forwarding-state preservation, preventing premature blackholing or permanent stale-route leaks', 'HIGH', 15, 'Verify EoR negotiation on every GR-enabled AFI/SAFI and enforce finite selection-deferral timers.'), ('bgp_gr_stale_route_events_and_hard_resets_streamed_to_siem', 'BGP Graceful-Restart activations, stale-path timer expirations, and RFC 8538 Hard-Reset events stream alerts to SIEM/BMP', 'MEDIUM', 15, 'Export BGP GR helper activations and stale-route expiry traps into SIEM for routing-availability monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgp-gr-edge-01', 'platform': 'iosxr-junos-arista-frr-bgp', 'cidr': '192.0.2.250/32', 'gr_restart_and_stale_path_timers_bounded_against_blackhole': True, 'rfc8538_notification_gr_hard_reset_honored_on_security_shutdown': True, 'untrusted_ebgp_peers_restricted_to_helper_only_or_disabled': True, 'eor_end_of_rib_marker_enforced_before_stale_purge_completion': True, 'bgp_gr_stale_route_events_and_hard_resets_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-gr-rfc4724-rfc8538-stale-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_gr_peers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_gr_rfc4724_rfc8538_stale_path_fw_auditor',
        "title": 'Enterprise BGP Graceful-Restart (RFC 4724 / RFC 8538) Stale-Path Retention & Notification-Abuse Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-gr-rfc4724-rfc8538-stale-sec/audit")
async def api_audit_fwv100a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Graceful-Restart (RFC 4724 / RFC 8538) Stale-Path Retention & Notification-Abuse Guard audit."""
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
