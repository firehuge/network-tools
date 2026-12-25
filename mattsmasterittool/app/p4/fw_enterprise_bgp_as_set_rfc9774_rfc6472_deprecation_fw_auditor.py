"""Enterprise BGP AS_SET Deprecation (RFC 9774 / RFC 6472) & RPKI ROV-Integrity Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_AS_SET_RFC9774_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9774 (Deprecation of AS_SET and AS_CONFED_SET in BGP)', 'RFC 6472 (Recommendation for Not Using AS_SET and AS_CONFED_SET in BGP)', 'RFC 6811 / RFC 9319 (RPKI Route Origin Validation & Minimal ROAs)', 'NIST SP 800-53 SC-7 / SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('local_bgp_aggregate_address_omits_as_set_keyword', 'All local BGP `aggregate-address` / `generate route` policies omit the deprecated `as-set` option (`RFC 9774`), preventing non-RPKI-validatable `AS_SET` announcements', 'CRITICAL', 25, 'Remove `as-set` from all BGP `aggregate-address` statements so aggregated prefixes originate cleanly under the enterprise ASN.'), ('ebgp_ingress_policy_rejects_routes_containing_as_set_or_as_confed_set', 'eBGP ingress route-maps on Internet and IXP peers reject prefixes carrying `AS_SET` (segment type 1) or `AS_CONFED_SET` (segment type 4) per `RFC 9774`', 'CRITICAL', 25, 'Add an eBGP inbound filter dropping routes containing `AS_SET` / `AS_CONFED_SET` segments.'), ('rpki_roa_covers_all_originated_summary_aggregates_cleanly', 'Every enterprise-originated BGP aggregate has a matching RPKI ROA with accurate `maxLength` so removing `AS_SET` preserves 100% RPKI `Valid` status globally', 'HIGH', 20, 'Verify RPKI ROAs cover all originated BGP aggregate prefixes under the enterprise origin ASN.'), ('atomic_aggregate_attribute_used_without_legacy_as_set_leak', 'Where proxy aggregation is required, routers signal `ATOMIC_AGGREGATE` / `AGGREGATOR` cleanly without leaking deprecated `AS_SET` path segments', 'HIGH', 15, 'Ensure proxy aggregates rely on `AGGREGATOR` / `ATOMIC_AGGREGATE` rather than `AS_SET`.'), ('received_as_set_route_rejections_logged_to_siem_bmp', 'Inbound BGP routes rejected for containing deprecated `AS_SET` / `AS_CONFED_SET` segments stream telemetry to BMP/SIEM', 'MEDIUM', 15, 'Log and export `AS_SET` ingress filter rejections via BMP/syslog to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-asset-01', 'platform': 'iosxe-iosxr-junos-arista-frr-bird-panos-fortios', 'cidr': '192.0.2.281/32', 'local_bgp_aggregate_address_omits_as_set_keyword': True, 'ebgp_ingress_policy_rejects_routes_containing_as_set_or_as_confed_set': True, 'rpki_roa_covers_all_originated_summary_aggregates_cleanly': True, 'atomic_aggregate_attribute_used_without_legacy_as_set_leak': True, 'received_as_set_route_rejections_logged_to_siem_bmp': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-as-set-rfc9774-sec."""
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
        "module": 'fw_enterprise_bgp_as_set_rfc9774_rfc6472_deprecation_fw_auditor',
        "title": 'Enterprise BGP AS_SET Deprecation (RFC 9774 / RFC 6472) & RPKI ROV-Integrity Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-as-set-rfc9774-sec/audit")
async def api_audit_fwv118a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP AS_SET Deprecation (RFC 9774 / RFC 6472) & RPKI ROV-Integrity Guard audit."""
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
