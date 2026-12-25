"""Enterprise DNS EDNS0 Buffer-Size (RFC 6891 / 1232-Byte Flag Day Cap) & Fragmentation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_EDNS0_RFC6891_1232_MTU_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6891 (Extension Mechanisms for DNS EDNS0)', 'DNS Flag Day 2020 (1232-Byte EDNS0 UDP Buffer Standard)', 'RFC 8900 (IP Fragmentation Considered Fragile)', 'NIST SP 800-81-2 (Secure Domain Name System Deployment)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('edns0_udp_buffer_size_capped_at_1232_bytes_on_all_resolvers', 'Recursive and authoritative DNS servers cap EDNS0 UDP payload size at 1232 bytes (DNS Flag Day 2020) instead of legacy 4096 bytes to avoid IP fragmentation', 'CRITICAL', 25, 'Set `edns-udp-size 1232` and `max-udp-size 1232` on BIND, Unbound, Infoblox, and firewall DNS proxies.'), ('tcp_53_fallback_permitted_for_truncated_tc_bit_responses', 'Perimeter firewalls permit TCP/53 fallback whenever oversized DNSSEC responses set the Truncated (`TC=1`) flag instead of dropping TCP DNS', 'CRITICAL', 25, 'Ensure perimeter firewall policies permit TCP/53 alongside UDP/53 for all authoritative and recursive DNS servers.'), ('fragmented_udp_53_dns_packets_dropped_to_block_cache_poison', 'Edge firewalls drop fragmented UDP/53 DNS responses to eliminate fragmentation-based DNS cache-poisoning and off-path spoofing', 'HIGH', 20, 'Drop fragmented UDP/53 packets at the perimeter once EDNS0 is capped at 1232 bytes and TCP/53 fallback is verified.'), ('any_query_and_oversized_txt_amplification_rate_limited', 'Authoritative DNS servers minimize `ANY` responses (RFC 8482) and enforce Response Rate Limiting (RRL) to block UDP amplification', 'HIGH', 15, 'Enable RFC 8482 `minimal-any` and DNS RRL on all public authoritative DNS servers.'), ('edns_truncation_spikes_and_frag_dns_drops_streamed_siem', 'Fragmented UDP/53 drops, excessive `TC=1` fallback spikes, and RRL slip/drop events stream telemetry to SIEM/NOC', 'MEDIUM', 15, 'Export fragmented DNS drop counters and RRL mitigation events into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'ext-dns-resolver-01', 'platform': 'bind-unbound-infoblox-panos-fortios-f5-dns', 'cidr': '198.51.100.191/32', 'edns0_udp_buffer_size_capped_at_1232_bytes_on_all_resolvers': True, 'tcp_53_fallback_permitted_for_truncated_tc_bit_responses': True, 'fragmented_udp_53_dns_packets_dropped_to_block_cache_poison': True, 'any_query_and_oversized_txt_amplification_rate_limited': True, 'edns_truncation_spikes_and_frag_dns_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-edns0-rfc6891-1232-mtu-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dns_resolvers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_edns0_rfc6891_1232_mtu_frag_fw_auditor',
        "title": 'Enterprise DNS EDNS0 Buffer-Size (RFC 6891 / 1232-Byte Flag Day Cap) & Fragmentation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-edns0-rfc6891-1232-mtu-sec/audit")
async def api_audit_fwv109b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS EDNS0 Buffer-Size (RFC 6891 / 1232-Byte Flag Day Cap) & Fragmentation Guard audit."""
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
