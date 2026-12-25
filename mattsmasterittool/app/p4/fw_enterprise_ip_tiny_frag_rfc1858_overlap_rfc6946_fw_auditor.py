"""Enterprise IPv4 Tiny-Fragment / Overlap (RFC 1858 / RFC 3128) & IPv6 Atomic-Fragment (RFC 6946) Reassembly Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IP_TINY_FRAG_RFC1858_OVERLAP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1858 (Tiny Fragment Attacks)', 'RFC 3128 (Protection Against Tiny Fragments)', 'RFC 5722 (Handling Overlapping IPv6 Fragments)', 'RFC 6946 (Processing IPv6 Atomic Fragments)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv4_tiny_fragments_splitting_tcp_header_dropped_per_rfc3128', 'Perimeter firewalls drop IPv4 tiny fragments (offset=1 or initial fragment lacking full L4 TCP/UDP header) per RFC 1858/3128 to prevent stateless ACL evasion', 'CRITICAL', 25, 'Enable IPv4 tiny-fragment and offset-1 drop protections in all perimeter firewall zone-protection profiles.'), ('overlapping_ipv4_and_ipv6_fragments_dropped_per_rfc5722', 'Reassembly engines unconditionally drop overlapping IPv4 and IPv6 fragments (RFC 5722) so attackers cannot craft ambiguous IDS/IPS evasion payloads', 'CRITICAL', 25, 'Enforce RFC 5722 overlapping-fragment drop policies on all edge NGFWs and IPS sensors.'), ('ipv6_atomic_fragments_isolated_and_non_initial_first_header_checked', 'IPv6 firewalls process atomic fragments (M=0, offset=0) in isolation per RFC 6946 and require the entire L4 header in the first fragment per RFC 7112', 'HIGH', 20, 'Enable RFC 6946 atomic-fragment isolation and RFC 7112 first-fragment completeness checks on IPv6 firewalls.'), ('virtual_reassembly_buffer_and_timeout_capped_against_frag_floods', 'Virtual fragment reassembly (VFR) caps max concurrent incomplete datagrams, max fragments per packet, and reassembly timeouts (<= 15-30s) to block memory exhaustion', 'HIGH', 15, 'Bound VFR max-datagram queues and shorten fragment reassembly timeouts on all internet-facing interfaces.'), ('fragment_evasion_and_reassembly_queue_drops_streamed_to_siem', 'Tiny-fragment drops, overlapping-fragment evasion hits, and VFR buffer-exhaustion events stream alerts to SIEM', 'MEDIUM', 15, 'Forward fragment-anomaly drop counters and VFR queue-full traps into SIEM for IPS evasion visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-edge-frag-scrubber-01', 'platform': 'panos-fortios-junos-iosxe-frag', 'cidr': '203.0.113.216/32', 'ipv4_tiny_fragments_splitting_tcp_header_dropped_per_rfc3128': True, 'overlapping_ipv4_and_ipv6_fragments_dropped_per_rfc5722': True, 'ipv6_atomic_fragments_isolated_and_non_initial_first_header_checked': True, 'virtual_reassembly_buffer_and_timeout_capped_against_frag_floods': True, 'fragment_evasion_and_reassembly_queue_drops_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ip-tiny-frag-rfc1858-overlap-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('frag_scrubbers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ip_tiny_frag_rfc1858_overlap_rfc6946_fw_auditor',
        "title": 'Enterprise IPv4 Tiny-Fragment / Overlap (RFC 1858 / RFC 3128) & IPv6 Atomic-Fragment (RFC 6946) Reassembly Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ip-tiny-frag-rfc1858-overlap-sec/audit")
async def api_audit_fwv102c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv4 Tiny-Fragment / Overlap (RFC 1858 / RFC 3128) & IPv6 Atomic-Fragment (RFC 6946) Reassembly Guard audit."""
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
