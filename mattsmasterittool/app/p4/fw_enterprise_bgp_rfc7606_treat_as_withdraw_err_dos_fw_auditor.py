"""Enterprise BGP Revised Error-Handling (RFC 7606 Treat-as-Withdraw) & Session-Reset DoS Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_RFC7606_ERROR_HANDLING_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7606 (Revised Error Handling for BGP UPDATE Messages)', 'RFC 9003 (Extended BGP Administrative Shutdown Communication)', 'RFC 7454 (BGP Operations and Security)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfc7606_treat_as_withdraw_enabled_on_all_ebgp_and_ibgp_sessions', 'All edge and Route-Reflector BGP daemons enforce RFC 7606 `treat-as-withdraw` / `attribute-discard` for malformed optional transitive attributes instead of tearing down the entire BGP session', 'CRITICAL', 25, 'Verify RFC 7606 revised BGP UPDATE error-handling (`treat-as-withdraw`) is enabled across all eBGP and iBGP speakers.'), ('unknown_optional_transitive_attributes_scrubbed_at_isp_edge', 'Border routers strip or quarantine unapproved/experimental unknown optional transitive path attributes from external eBGP peers to stop Internet-wide malformed-UPDATE propagation', 'CRITICAL', 25, 'Enable unknown/unapproved BGP path-attribute filtering at Internet peering edges to prevent propagation of malformed UPDATEs.'), ('rfc9003_shutdown_communication_enabled_for_planned_resets', 'BGP peers support RFC 9003 Administrative Shutdown Communication (`<= 255` UTF-8 bytes) so planned maintenance resets are unambiguously distinguished from attacks', 'HIGH', 20, 'Enable RFC 9003 BGP Shutdown Communication on all peering routers and require ticket IDs in maintenance messages.'), ('bgp_notification_rate_limit_and_dampen_session_flap_active', 'BGP peering templates enforce session-flap dampening and `NOTIFICATION` rate-limiting to protect router control-plane CPU during peer misbehavior', 'HIGH', 15, 'Enable BGP peer-session flap dampening and notification logging/rate-limiting on all eBGP sessions.'), ('treat_as_withdraw_malformed_updates_and_resets_streamed_siem', 'RFC 7606 `treat-as-withdraw` events, `attribute-discard` counts, and BGP `NOTIFICATION` resets stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward RFC 7606 malformed-UPDATE syslog/BMP events and BGP `NOTIFICATION` codes into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-7606-01', 'platform': 'iosxe-xr-junos-arista-frr-bird-panos-fortios', 'cidr': '198.51.100.233/32', 'rfc7606_treat_as_withdraw_enabled_on_all_ebgp_and_ibgp_sessions': True, 'unknown_optional_transitive_attributes_scrubbed_at_isp_edge': True, 'rfc9003_shutdown_communication_enabled_for_planned_resets': True, 'bgp_notification_rate_limit_and_dampen_session_flap_active': True, 'treat_as_withdraw_malformed_updates_and_resets_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-rfc7606-error-handling-sec."""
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
        "module": 'fw_enterprise_bgp_rfc7606_treat_as_withdraw_err_dos_fw_auditor',
        "title": 'Enterprise BGP Revised Error-Handling (RFC 7606 Treat-as-Withdraw) & Session-Reset DoS Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-rfc7606-error-handling-sec/audit")
async def api_audit_fwv113c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Revised Error-Handling (RFC 7606 Treat-as-Withdraw) & Session-Reset DoS Guard audit."""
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
