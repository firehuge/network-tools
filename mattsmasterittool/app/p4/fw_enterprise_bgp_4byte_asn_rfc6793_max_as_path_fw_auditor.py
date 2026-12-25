"""Enterprise BGP 4-Byte ASN (RFC 6793) AS_TRANS/AS23456 Sanitization & Max-AS-Path Limit Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_4BYTE_ASN_RFC6793_MAX_AS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6793 (BGP Support for Four-Octet Autonomous System Number Space)', 'RFC 7606 (Revised Error Handling for BGP UPDATE Messages)', 'RFC 7454 (BGP Operations and Security)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('four_byte_asn_capability_rfc6793_enabled_on_all_bgp_speakers', 'Native 4-byte ASN capability (RFC 6793, `asplain` notation) is enabled across all internal and external BGP speakers with zero legacy 2-byte fallback', 'CRITICAL', 25, 'Enable 4-byte ASN capability globally and standardize on `asplain` notation across all BGP routers.'), ('bgp_max_as_path_length_limit_enforced_against_prepend_dos', 'Inbound eBGP sessions enforce a strict `maxas-limit` (e.g., <= 50-100 AS hops) to reject hyper-prepended AS_PATH DoS / parser-crash updates', 'CRITICAL', 25, 'Configure `bgp maxas-limit 75` (or equivalent inbound AS_PATH length filter) on all external BGP peers.'), ('as_trans_23456_and_as0_rfc7607_rejected_on_4byte_sessions', 'Inbound eBGP policies reject `AS 0` (RFC 7607) and unexpected `AS_TRANS` (23456) leakage on native 4-byte BGP sessions', 'HIGH', 20, 'Add inbound AS-path filters rejecting `AS 0` and unexpected `23456` on all 4-byte-capable eBGP peers.'), ('rfc7606_treat_as_withdraw_error_handling_enabled', 'BGP speakers implement RFC 7606 `treat-as-withdraw` for malformed optional-transitive attributes instead of resetting entire eBGP sessions', 'HIGH', 15, 'Verify RFC 7606 revised BGP error handling is active so malformed peer attributes do not cause session-reset outages.'), ('maxas_rejections_and_malformed_as_path_events_logged_siem', 'Rejected oversized AS_PATH updates, `AS 0` violations, and RFC 7606 treat-as-withdraw events stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export BGP `maxas-limit` drops and malformed UPDATE attribute warnings into SIEM for routing-security triage.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'transit-edge-bgp-01', 'platform': 'iosxe-xr-junos-arista-frr-panos', 'cidr': '198.51.100.151/32', 'four_byte_asn_capability_rfc6793_enabled_on_all_bgp_speakers': True, 'bgp_max_as_path_length_limit_enforced_against_prepend_dos': True, 'as_trans_23456_and_as0_rfc7607_rejected_on_4byte_sessions': True, 'rfc7606_treat_as_withdraw_error_handling_enabled': True, 'maxas_rejections_and_malformed_as_path_events_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-4byte-asn-rfc6793-max-as-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_asn_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_4byte_asn_rfc6793_max_as_path_fw_auditor',
        "title": 'Enterprise BGP 4-Byte ASN (RFC 6793) AS_TRANS/AS23456 Sanitization & Max-AS-Path Limit Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-4byte-asn-rfc6793-max-as-sec/audit")
async def api_audit_fwv105c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP 4-Byte ASN (RFC 6793) AS_TRANS/AS23456 Sanitization & Max-AS-Path Limit Guard audit."""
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
