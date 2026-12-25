"""Enterprise IPv6 Flow-Label (RFC 6437) Covert-Channel Scrubbing & Stateful-Firewall ECMP-Hash Integrity Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_FLOW_LABEL_RFC6437_SCRUB_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6437 (IPv6 Flow Label Specification)', 'RFC 6438 (IPv6 Flow Label for ECMP/LAG)', 'RFC 7098 (Flow Label Load Balancing)', 'NIST SP 800-53 SC-7 / SC-31']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('perimeter_firewall_zeroes_or_rehashes_untrusted_ipv6_flow_labels', 'Internet/untrusted-zone IPv6 firewalls scrub or cryptographically re-hash incoming 20-bit IPv6 Flow Labels so attackers cannot exfiltrate data via covert Flow-Label channels', 'CRITICAL', 25, 'Configure perimeter IPv6 scrubbers to zero or deterministically re-hash untrusted 20-bit Flow Labels on ingress.'), ('stateful_firewall_and_adc_ignore_forged_flow_label_for_session_match', 'Stateful IPv6 firewalls and load balancers bind sessions to verified 5-tuples rather than trusting attacker-controlled Flow Labels for asymmetric ECMP steering', 'CRITICAL', 25, 'Disable untrusted Flow-Label-only ECMP steering ahead of stateful firewalls so attackers cannot force asymmetric session splits.'), ('internal_ecmp_lag_uses_5tuple_plus_verified_entropy_seed', 'Internal IPv6 ECMP and LAG fabrics use randomized per-switch hash seeds with full 5-tuple entropy to prevent ECMP polarization and single-link saturation', 'HIGH', 20, 'Enable unique per-node ECMP hash seeds and 5-tuple hashing across leaf-spine IPv6 switches.'), ('ipv6_extension_header_chain_depth_and_hop_by_hop_bounded', 'IPv6 perimeter scrubbers cap extension-header chain depth and drop unauthorized Hop-by-Hop options paired with mutated Flow Labels', 'HIGH', 15, 'Restrict IPv6 extension-header chains and drop non-essential Hop-by-Hop options at untrusted borders.'), ('high_entropy_flow_label_anomalies_and_ecmp_imbalance_logged_to_siem', 'Suspicious per-flow IPv6 Flow-Label mutation (covert signaling) and ECMP link-imbalance alerts stream into SIEM/NPM', 'MEDIUM', 15, 'Monitor IPv6 Flow-Label mutation anomalies and export covert-channel alerts to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ipv6-flowlabel-guard-01', 'platform': 'panos-fortios-junos-arista-ipv6', 'cidr': '2001:db8:208::1/128', 'perimeter_firewall_zeroes_or_rehashes_untrusted_ipv6_flow_labels': True, 'stateful_firewall_and_adc_ignore_forged_flow_label_for_session_match': True, 'internal_ecmp_lag_uses_5tuple_plus_verified_entropy_seed': True, 'ipv6_extension_header_chain_depth_and_hop_by_hop_bounded': True, 'high_entropy_flow_label_anomalies_and_ecmp_imbalance_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-flow-label-rfc6437-scrub-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_edges') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_flow_label_rfc6437_covert_scrub_fw_auditor',
        "title": 'Enterprise IPv6 Flow-Label (RFC 6437) Covert-Channel Scrubbing & Stateful-Firewall ECMP-Hash Integrity Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-flow-label-rfc6437-scrub-sec/audit")
async def api_audit_fwv100c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 Flow-Label (RFC 6437) Covert-Channel Scrubbing & Stateful-Firewall ECMP-Hash Integrity Guard audit."""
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
