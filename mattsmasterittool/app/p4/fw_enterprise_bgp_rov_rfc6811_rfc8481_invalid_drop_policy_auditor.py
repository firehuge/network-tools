"""Enterprise BGP Prefix-Origin Validation (ROV, RFC 6811 / RFC 8481) Policy Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ROV_RFC6811_RFC8481_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6811 (BGP Prefix Origin Validation)', 'RFC 8481 (Clarifications to BGP Origin Validation Based on Resource Public Key Infrastructure - RPKI)', 'RFC 8097 (BGP Prefix Origin Validation State Extended Community)', 'MANRS / NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rpki_rov_invalid_routes_unconditionally_dropped_on_all_ebgp', 'All Internet-facing eBGP import policies unconditionally drop RPKI `Invalid` routes (RFC 6811 / RFC 8481) rather than merely lowering `LOCAL_PREF`', 'CRITICAL', 25, 'Configure inbound eBGP policies to unconditionally reject RPKI `Invalid` prefixes on every ISP and IXP border router.'), ('redundant_rpki_validators_and_stale_vrp_fail_safe_configured', 'Border routers peer with >= 2 diverse RPKI validator implementations (e.g., Routinator + Fort/OctoRPKI) over authenticated RTR with bounded stale-VRP timers', 'CRITICAL', 25, 'Deploy at least two independent RPKI validators with authenticated RTR sessions and defined stale-VRP retention timers.'), ('rfc8097_origin_validation_extended_community_scrubbed_at_ebgp', 'RFC 8097 Origin Validation State Extended Communities (`0x4300`) are scrubbed on inbound eBGP so external peers cannot forge `Valid` states into internal iBGP', 'HIGH', 20, 'Strip RFC 8097 Origin Validation State extended communities on all inbound eBGP sessions and re-compute ROV locally.'), ('own_org_roas_published_with_exact_maxlength_for_all_pi_pa_blocks', 'Every organization-owned IPv4 and IPv6 prefix has an active RPKI ROA with exact `maxLength` matching announced prefix lengths to prevent sub-prefix hijacks', 'HIGH', 15, 'Publish tight `maxLength` RPKI ROAs for 100% of announced organization IPv4 and IPv6 prefixes.'), ('rov_invalid_drop_spikes_and_rtr_validator_outages_logged_siem', 'RPKI `Invalid` route drop spikes, validator RTR disconnects, and own-prefix ROA drift stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Stream RPKI ROV `Invalid` drop counters and RTR validator health events into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-rov-01', 'platform': 'iosxe-xr-junos-arista-frr-bird-panos-fortios', 'cidr': '192.0.2.241/32', 'rpki_rov_invalid_routes_unconditionally_dropped_on_all_ebgp': True, 'redundant_rpki_validators_and_stale_vrp_fail_safe_configured': True, 'rfc8097_origin_validation_extended_community_scrubbed_at_ebgp': True, 'own_org_roas_published_with_exact_maxlength_for_all_pi_pa_blocks': True, 'rov_invalid_drop_spikes_and_rtr_validator_outages_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-rov-rfc6811-rfc8481-sec."""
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
        "module": 'fw_enterprise_bgp_rov_rfc6811_rfc8481_invalid_drop_policy_auditor',
        "title": 'Enterprise BGP Prefix-Origin Validation (ROV, RFC 6811 / RFC 8481) Policy Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-rov-rfc6811-rfc8481-sec/audit")
async def api_audit_fwv114a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Prefix-Origin Validation (ROV, RFC 6811 / RFC 8481) Policy Guard audit."""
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
