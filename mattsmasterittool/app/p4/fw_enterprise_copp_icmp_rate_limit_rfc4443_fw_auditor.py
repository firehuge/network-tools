"""Enterprise Control-Plane Policing (CoPP) & ICMPv4/ICMPv6 (RFC 4443) Unreachable/Time-Exceeded Rate-Limit Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_COPP_ICMP_RATE_LIMIT_RFC4443_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4443 (ICMPv6 Error Rate-Limiting Section 2.4)', 'RFC 6192 (Protecting the Router Control Plane)', 'RFC 7404 (Using Only Link-Local Addressing Inside an IPv6 Network)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('copp_policy_attached_with_class_based_cir_policers', 'Hardware Control-Plane Policing (CoPP) is attached with separate CIR policers for routing protocols, management, and default punt queues', 'CRITICAL', 25, 'Deploy a class-based CoPP policy isolating BGP/OSPF/BFD from untrusted punt traffic and low-priority ICMP/TTL-expired packets.'), ('icmpv4_and_icmpv6_error_generation_rate_limited', 'Router-generated ICMPv4 Destination-Unreachable/TTL-Exceeded and ICMPv6 RFC 4443 error messages are token-bucket rate-limited', 'CRITICAL', 25, 'Configure `ip icmp rate-limit unreachable` and `ipv6 icmp error-interval` per RFC 4443 Section 2.4 to prevent CPU punt exhaustion.'), ('ip_options_and_ttl_1_glean_punts_strictly_policed', 'IPv4 options, IPv6 hop-by-hop extension headers, and ARP/ND glean punts are severely rate-limited or dropped in hardware', 'HIGH', 20, 'Police IP-options and glean/resolve punts to minimal CIR in CoPP so scanning floods cannot starve control-plane CPU.'), ('default_copp_class_drops_or_strictly_caps_unknown_punts', 'The CoPP catch-all `class-default` queue enforces a strict low-rate cap and logs excess drops rather than permitting unlimited CPU punts', 'HIGH', 15, 'Cap `class-default` in CoPP to a low baseline pps/bps threshold so unclassified packets cannot exhaust route-processor CPU.'), ('copp_queue_drop_counters_and_cpu_spikes_monitored_siem', 'Per-class CoPP exceed/violate counters and route-processor punt spikes stream to SIEM/NMS for early DoS detection', 'MEDIUM', 15, 'Poll or stream CoPP class-drop telemetry via gNMI/SNMP/syslog into SIEM with alerting on sustained punt drops.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-edge-copp-01', 'platform': 'iosxe-nxos-arista-junos-panos', 'cidr': '198.51.100.20/32', 'copp_policy_attached_with_class_based_cir_policers': True, 'icmpv4_and_icmpv6_error_generation_rate_limited': True, 'ip_options_and_ttl_1_glean_punts_strictly_policed': True, 'default_copp_class_drops_or_strictly_caps_unknown_punts': True, 'copp_queue_drop_counters_and_cpu_spikes_monitored_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for copp-icmp-rate-limit-rfc4443-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('copp_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_copp_icmp_rate_limit_rfc4443_fw_auditor',
        "title": 'Enterprise Control-Plane Policing (CoPP) & ICMPv4/ICMPv6 (RFC 4443) Unreachable/Time-Exceeded Rate-Limit Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/copp-icmp-rate-limit-rfc4443-sec/audit")
async def api_audit_fwv103b(request: Request) -> Dict[str, Any]:
    """Run Enterprise Control-Plane Policing (CoPP) & ICMPv4/ICMPv6 (RFC 4443) Unreachable/Time-Exceeded Rate-Limit Guard audit."""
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
