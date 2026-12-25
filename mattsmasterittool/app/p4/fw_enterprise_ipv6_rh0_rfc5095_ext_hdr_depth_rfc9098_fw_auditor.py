"""Enterprise IPv6 Routing-Header Type-0 (RH0, RFC 5095) & Extension-Header Depth (RFC 9098) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_RH0_RFC5095_EXT_HDR_RFC9098_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5095 (Deprecation of Type 0 Routing Headers in IPv6)', 'RFC 9098 (Operational Implications of IPv6 Packets with Extension Headers)', 'RFC 9288 (Recommendations on the Filtering of IPv6 Packets Containing IPv6 Extension Headers)', 'NIST SP 800-119 (Guidelines for the Secure Deployment of IPv6)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv6_routing_header_type_0_rh0_unconditionally_dropped_at_edge', 'All perimeter firewalls and edge routers unconditionally drop IPv6 Routing Header Type 0 (`RH0`, RFC 5095) to eliminate source-routing amplification and ACL bypasses', 'CRITICAL', 25, 'Enable IPv6 `RH0` unconditional drop at every IPv6 edge router and firewall zone-protection profile.'), ('excessive_extension_header_chains_and_unknown_headers_dropped', 'Firewalls enforce maximum IPv6 Extension Header chain depth (RFC 9098 / RFC 9288) and drop packets where Layer-4 headers are pushed beyond hardware parsing limits', 'CRITICAL', 25, 'Configure strict IPv6 extension-header chain-depth limits and drop unparseable or unknown extension headers at the perimeter.'), ('ipv6_hop_by_hop_options_rate_limited_or_dropped_from_untrusted', 'Untrusted IPv6 Hop-by-Hop (`Next Header = 0`) option packets are dropped or strictly CoPP rate-limited to prevent router slow-path CPU exhaustion', 'HIGH', 20, 'Drop or hardware rate-limit untrusted IPv6 Hop-by-Hop option headers at edge interfaces.'), ('ipv6_first_fragment_contains_complete_l4_header_rfc7112_enforced', 'Perimeter firewalls enforce RFC 7112 requiring the first IPv6 fragment to carry the entire IPv6 header chain and Layer-4 header, blocking fragment-evasion attacks', 'HIGH', 15, 'Enable RFC 7112 incomplete-header-chain fragment drop (`ipv6 fragment-header-incomplete drop`) on all IPv6 firewalls.'), ('ipv6_rh0_and_malformed_ext_header_drops_streamed_to_siem', 'Dropped `RH0`, excessive extension-header chain, and RFC 7112 fragment-evasion counters stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Forward IPv6 extension-header anomaly drop logs and counters into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'ipv6-edge-fw-01', 'platform': 'panos-fortios-f5-iosxe-junos-pfsense-vyos', 'cidr': '2001:db8:220::1/128', 'ipv6_routing_header_type_0_rh0_unconditionally_dropped_at_edge': True, 'excessive_extension_header_chains_and_unknown_headers_dropped': True, 'ipv6_hop_by_hop_options_rate_limited_or_dropped_from_untrusted': True, 'ipv6_first_fragment_contains_complete_l4_header_rfc7112_enforced': True, 'ipv6_rh0_and_malformed_ext_header_drops_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-rh0-rfc5095-ext-hdr-rfc9098-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_edge_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_rh0_rfc5095_ext_hdr_depth_rfc9098_fw_auditor',
        "title": 'Enterprise IPv6 Routing-Header Type-0 (RH0, RFC 5095) & Extension-Header Depth (RFC 9098) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-rh0-rfc5095-ext-hdr-rfc9098-sec/audit")
async def api_audit_fwv110c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 Routing-Header Type-0 (RH0, RFC 5095) & Extension-Header Depth (RFC 9098) Guard audit."""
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
