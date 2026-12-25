"""Enterprise IPv4 Source-Routing (LSRR/SSRR, RFC 7126), IPv6 RH0 (RFC 5095) & ICMP Redirect/Timestamp Perimeter Drop Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IP_LSRR_SSRR_ICMP_REDIRECT_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7126 (IP Options Filtering)', 'RFC 5095 (IPv6 RH0 Deprecation)', 'RFC 792 / RFC 4890 (ICMP Filtering)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv4_lsrr_ssrr_and_record_route_ip_options_dropped', 'Perimeter firewalls and routers drop IPv4 Loose Source Routing (LSRR), Strict Source Routing (SSRR), and Record-Route IP options per RFC 7126', 'CRITICAL', 25, 'Disable IP source-route processing (`no ip source-route`) and drop LSRR/SSRR/RR IPv4 options in zone-protection profiles.'), ('ipv6_routing_header_type_0_rh0_strictly_dropped', 'All IPv6 perimeter interfaces unconditionally drop deprecated Routing Header Type 0 (RH0, RFC 5095) to prevent amplification and ACL bypass', 'CRITICAL', 25, 'Enable IPv6 RH0 extension-header drop on all edge routers and firewalls per RFC 5095.'), ('icmpv4_redirect_and_source_quench_blocked_at_borders', 'ICMPv4 Redirect (Type 5) and deprecated Source-Quench (Type 4) messages are blocked inbound and disabled outbound on routed interfaces', 'HIGH', 20, 'Configure `no ip redirects` on routed interfaces and drop inbound ICMP Type 4 and Type 5 at all security zone boundaries.'), ('icmpv4_timestamp_and_address_mask_recon_types_dropped', 'ICMPv4 Timestamp (Type 13/14) and Address-Mask (Type 17/18) reconnaissance packets are dropped at untrusted perimeters', 'HIGH', 15, 'Drop ICMPv4 Types 13, 14, 17, and 18 in perimeter ACLs and firewall zone-protection policies.'), ('ip_option_and_icmp_anomaly_drops_rate_limited_to_siem', 'Dropped source-routed, RH0, and malformed ICMP packets are rate-limited and logged to SIEM for recon/evasion detection', 'MEDIUM', 15, 'Enable rate-limited logging for IP-option and ICMP anomaly drops and alert SIEM on sustained spikes.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-edge-fw-options-01', 'platform': 'panos-fortios-iosxe-junos', 'cidr': '203.0.113.212/32', 'ipv4_lsrr_ssrr_and_record_route_ip_options_dropped': True, 'ipv6_routing_header_type_0_rh0_strictly_dropped': True, 'icmpv4_redirect_and_source_quench_blocked_at_borders': True, 'icmpv4_timestamp_and_address_mask_recon_types_dropped': True, 'ip_option_and_icmp_anomaly_drops_rate_limited_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ip-lsrr-ssrr-icmp-redirect-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('perimeter_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ip_lsrr_ssrr_icmp_redirect_drop_fw_auditor',
        "title": 'Enterprise IPv4 Source-Routing (LSRR/SSRR, RFC 7126), IPv6 RH0 (RFC 5095) & ICMP Redirect/Timestamp Perimeter Drop Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ip-lsrr-ssrr-icmp-redirect-sec/audit")
async def api_audit_fwv96c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv4 Source-Routing (LSRR/SSRR, RFC 7126), IPv6 RH0 (RFC 5095) & ICMP Redirect/Timestamp Perimeter Drop Guard audit."""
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
